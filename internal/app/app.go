package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"immuti/internal/guard"
	"immuti/internal/s3"
)

type Config struct {
	Version  string
	State    string // /var/lib/immuti/app
	Mount    string // /immuti
	Socket   string
	Web      string // listen address of console and API
	S3       string // listen address of the S3 endpoint
	S3TLS12  bool   // also accept TLS 1.2 on the S3 port
	ResetTok string // written by the local console to allow a new administrator
}

type App struct {
	cfg    Config
	guard  *guard.Client
	state  *stateStore
	store  atomic.Pointer[s3.Store]
	s3srv  atomic.Pointer[s3.Server]
	alerts alerts
	met    metrics
	cert   atomic.Pointer[tls.Certificate]

	openMu sync.Mutex
	stMu   sync.Mutex
	status guard.SystemStatus
	disks  []guard.Disk

	sessMu   sync.Mutex
	sessions map[string]*session
	fails    map[string]*failure
	pending  *pendingAdmin
	setupTok string

	sent      int64
	sentSaved time.Time
	sendFails int

	logCh  chan string
	alarmM sync.Mutex
	alarms map[string]time.Time
}

func New(cfg Config) (*App, error) {
	if err := os.MkdirAll(cfg.State, 0o700); err != nil {
		return nil, err
	}
	st, err := openState(filepath.Join(cfg.State, "state.json"), filepath.Join(cfg.Mount, "system/app/state.json"))
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, guard: guard.NewClient(cfg.Socket), state: st, alerts: alerts{active: map[string]*Alert{}},
		sessions: map[string]*session{}, fails: map[string]*failure{}, logCh: make(chan string, 20000), alarms: map[string]time.Time{}}
	if err := a.loadCert(); err != nil {
		return nil, err
	}
	return a, a.initSetup()
}

// openStore starts S3 once the pool is available.
func (a *App) openStore() error {
	a.openMu.Lock()
	defer a.openMu.Unlock()
	if a.store.Load() != nil {
		return nil
	}
	dir := filepath.Join(a.cfg.Mount, "system/app")
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	s, err := s3.OpenStore(filepath.Join(a.cfg.Mount, "s3"), filepath.Join(dir, "index"), a.guard)
	if err != nil {
		return err
	}
	a.store.Store(s)
	a.s3srv.Store(&s3.Server{Store: s, Guard: a.guard, FindKey: a.state.findKey, Region: "us-east-1", Version: a.cfg.Version, Alarm: a.alarm,
		Log: func(l string) {
			select {
			case a.logCh <- l:
			default:
				// Never drop silently: a gap in the access log is itself an event.
				a.alarm(guard.Event{Kind: "access.log", Severity: "critical", Msg: "Zugriffsprotokoll überlastet, Einträge gingen verloren"})
			}
		}})
	return nil
}

// alarm writes an audit event, at most one per kind, source and message in ten
// seconds, so that a scanner cannot flood the log.
func (a *App) alarm(e guard.Event) {
	k := e.Kind + "|" + e.Source + "|" + e.Msg
	a.alarmM.Lock()
	if time.Since(a.alarms[k]) < 10*time.Second {
		a.alarmM.Unlock()
		return
	}
	if len(a.alarms) > 5000 {
		clear(a.alarms)
	}
	a.alarms[k] = time.Now()
	a.alarmM.Unlock()
	go a.guard.Log(e)
}

func (a *App) refresh() {
	var st guard.SystemStatus
	if err := a.guard.Call("Status", nil, &st); err != nil {
		return
	}
	a.stMu.Lock()
	a.status = st
	a.stMu.Unlock()
	if st.Pool.Exists && st.Pool.State != "UNAVAIL" {
		if err := a.openStore(); err != nil {
			log.Printf("open store: %v", err)
		}
	}
}

func (a *App) snapshotStatus() (guard.SystemStatus, []guard.Disk) {
	a.stMu.Lock()
	defer a.stMu.Unlock()
	return a.status, a.disks
}

func (a *App) loop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for i := 0; ; i++ {
		a.refresh()
		if i%6 == 0 {
			var d []guard.Disk
			if a.guard.Call("Disks", nil, &d) == nil {
				a.stMu.Lock()
				a.disks = d
				a.stMu.Unlock()
			}
		}
		a.met.sample(a.store.Load())
		st, d := a.snapshotStatus()
		var c AlertConfig
		a.state.view(func(s *State) { c = s.Alerts })
		if st.Version != "" {
			a.alerts.apply(conditions(st, d, c), a.guard.Log)
		}
		if i%720 == 0 {
			if s := a.store.Load(); s != nil {
				s.ExpireUploads(7 * 24 * time.Hour)
			}
		}
		a.expireSessions()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) forwardLoop(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.forward()
		}
	}
}

// accessLoop hands the access log to the guard in batches.
func (a *App) accessLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var buf []string
	flush := func() {
		for len(buf) > 0 {
			n := min(len(buf), 5000)
			if err := a.guard.Call("AccessAppend", map[string]any{"lines": buf[:n]}, nil); err != nil {
				if len(buf) > 100000 {
					buf = buf[n:]
				}
				return
			}
			buf = buf[n:]
		}
		buf = nil
	}
	for {
		select {
		case l := <-a.logCh:
			if buf = append(buf, l); len(buf) >= 1000 {
				flush()
			}
		case <-t.C:
			flush()
		case <-ctx.Done():
			flush()
			return
		}
	}
}

// --- TLS ---

func (a *App) certFiles() (string, string) {
	return filepath.Join(a.cfg.State, "tls.crt"), filepath.Join(a.cfg.State, "tls.key")
}

func (a *App) loadCert() error {
	cf, kf := a.certFiles()
	c, err := tls.LoadX509KeyPair(cf, kf)
	if errors.Is(err, os.ErrNotExist) {
		return a.renewCert(nil)
	}
	if err != nil {
		return err
	}
	a.cert.Store(&c)
	return nil
}

// renewCert creates a self-signed certificate for the current addresses of this
// system and the given additional names.
func (a *App) renewCert(names []string) error {
	cb, kb, err := selfSigned(names)
	if err != nil {
		return err
	}
	return a.saveCert(cb, kb)
}

func (a *App) saveCert(cert, key []byte) error {
	cf, kf := a.certFiles()
	if err := writeSync(kf, key); err != nil {
		return err
	}
	if err := writeSync(cf, cert); err != nil {
		return err
	}
	return a.loadCert()
}

func selfSigned(names []string) (cert, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Immuti " + host}, DNSNames: []string{host, "localhost"},
		// Backdated: the hardware clock may be wrong at first start.
		NotBefore: time.Now().AddDate(-1, 0, 0), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	as, _ := net.InterfaceAddrs()
	for _, x := range as {
		if n, ok := x.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
			t.IPAddresses = append(t.IPAddresses, n.IP)
		}
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip == nil {
			if !slices.Contains(t.DNSNames, n) {
				t.DNSNames = append(t.DNSNames, n)
			}
		} else if !slices.ContainsFunc(t.IPAddresses, ip.Equal) {
			t.IPAddresses = append(t.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

func (a *App) tlsConfig(tls12 bool) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return a.cert.Load(), nil }}
	if tls12 {
		c.MinVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}
	}
	return c
}

func (a *App) s3TLS12() bool {
	on := a.cfg.S3TLS12
	a.state.view(func(s *State) { on = on || s.S3TLS12 })
	return on
}

// s3TLSConfig follows the setting for every new connection. A refused old
// client is reported, as its own error message rarely names the reason.
func (a *App) s3TLSConfig() *tls.Config {
	strict, compat := a.tlsConfig(false), a.tlsConfig(true)
	c := a.tlsConfig(true)
	c.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
		if a.s3TLS12() {
			return compat, nil
		}
		if len(ch.SupportedVersions) > 0 && !slices.Contains(ch.SupportedVersions, tls.VersionTLS13) {
			ip, _, _ := net.SplitHostPort(ch.Conn.RemoteAddr().String())
			a.alarm(guard.Event{Kind: "s3.tls.old", Severity: "warning", Source: ip, Msg: "S3-Verbindung abgelehnt: Das Programm beherrscht kein TLS 1.3. TLS 1.2 lässt sich unter System zulassen"})
		}
		return strict, nil
	}
	return c
}

// cleanupLoop purges old versions in buckets that ask for it.
func (a *App) cleanupLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st := a.store.Load()
		if st == nil {
			continue
		}
		for _, b := range st.Buckets() {
			if b.KeepDays < 1 {
				continue
			}
			var c guard.ClockStatus
			if err := a.guard.Call("Now", nil, &c); err != nil {
				break
			}
			n, size, err := st.Cleanup(ctx, b, c.Wall)
			if n > 0 {
				a.guard.Log(guard.Event{Kind: "bucket.cleanup", Actor: "system", Msg: fmt.Sprintf("Bucket %s: %d abgelaufene alte Versionen entfernt, %d MB frei", b.Name, n, size/1e6)})
			}
			if err != nil {
				log.Printf("cleanup %s: %v", b.Name, err)
			}
		}
	}
}

// Run serves until ctx ends.
func (a *App) Run(ctx context.Context) error {
	a.refresh()
	go a.loop(ctx)
	go a.forwardLoop(ctx)
	cleaned := make(chan struct{})
	go func() { a.cleanupLoop(ctx); close(cleaned) }()
	logDone := make(chan struct{})
	go func() { a.accessLoop(ctx); close(logDone) }()

	quiet := log.New(tlsNoise{}, "", 0)
	web := &http.Server{Handler: a.webHandler(), TLSConfig: a.tlsConfig(false), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: quiet}
	s3h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s := a.s3srv.Load(); s != nil {
			s.ServeHTTP(w, r)
			return
		}
		http.Error(w, "storage not ready", http.StatusServiceUnavailable)
	})
	obj := &http.Server{Handler: s3h, TLSConfig: a.s3TLSConfig(), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute, ErrorLog: quiet, MaxHeaderBytes: 64 << 10}
	errc := make(chan error, 2)
	for _, x := range []struct {
		s    *http.Server
		addr string
	}{{web, a.cfg.Web}, {obj, a.cfg.S3}} {
		ln, err := net.Listen("tcp", x.addr)
		if err != nil {
			return err
		}
		go func() { errc <- x.s.ServeTLS(ln, "", "") }()
	}
	log.Printf("web %s, s3 %s", a.cfg.Web, a.cfg.S3)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sc, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	web.Shutdown(sc)
	obj.Shutdown(sc)
	<-logDone
	<-cleaned
	if s := a.store.Load(); s != nil {
		return s.Close()
	}
	return nil
}

// tlsNoise drops handshake errors of scanners and certificate warnings.
type tlsNoise struct{}

func (tlsNoise) Write(b []byte) (int, error) {
	if !strings.Contains(string(b), "TLS handshake error") {
		os.Stderr.Write(b)
	}
	return len(b), nil
}
