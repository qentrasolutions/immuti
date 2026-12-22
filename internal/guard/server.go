package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Config selects paths. Dev replaces ZFS and the network with harmless stubs.
type Config struct {
	Version string
	State   string // /var/lib/immuti/guard
	Mount   string // /immuti
	Socket  string // /run/immuti/guard.sock
	Extra   string // /var/lib/extrausers
	User    string // account of the unprivileged service
	Dev     bool
}

// Guard is the privileged service.
type Guard struct {
	notice string
	cfg    Config
	clock  *Clock
	audit  *Audit
	access *AccessLog
	store  Storage
	shares *Shares
	upd    *updater
	smart  smartCache
	gid    int
	uid    int
	start  time.Time

	mu     sync.Mutex
	seal   *Sealer // nil until the pool is available
	pool   PoolStatus
	poolMu sync.Mutex
	netMu  sync.Mutex
	upMu   sync.Mutex
}

func New(cfg Config) (*Guard, error) {
	if err := os.MkdirAll(cfg.State, 0o700); err != nil {
		return nil, err
	}
	g := &Guard{cfg: cfg, start: time.Now(), upd: newUpdater(cfg.Version)}
	if u, err := user.Lookup(cfg.User); err == nil {
		g.uid, _ = strconv.Atoi(u.Uid)
		g.gid, _ = strconv.Atoi(u.Gid)
	} else if !cfg.Dev {
		return nil, err
	}
	var err error
	g.clock, err = NewClock(filepath.Join(cfg.State, "clock.json"), func(sev, msg string, data map[string]any) {
		g.audit.Append(Event{Kind: "clock", Severity: sev, Actor: "system", Msg: msg, Data: data})
	})
	if err != nil {
		return nil, err
	}
	if cfg.Dev {
		g.clock.setWall = func(time.Time) error { return errors.New("Entwicklungsmodus") }
	}
	if g.audit, err = NewAudit(filepath.Join(cfg.State, "audit"), g.clock.Now); err != nil {
		return nil, err
	}
	g.access = &AccessLog{dir: filepath.Join(cfg.Mount, kindSystem, "access"), now: g.clock.Now, keep: 365}
	if cfg.Dev {
		g.store = &dirStorage{root: cfg.Mount, now: g.clock.Now}
	} else {
		g.store = &zfsStorage{mount: cfg.Mount, state: cfg.State, now: g.clock.Now}
	}
	if err := g.store.Open(); err != nil {
		// Keep running: the console must be able to show what is wrong.
		log.Printf("storage: %v", err)
		g.audit.Append(Event{Kind: "pool", Severity: "critical", Actor: "system", Msg: "Speicherpool konnte nicht geöffnet werden: " + err.Error()})
	}
	smb := &samba{dir: filepath.Join(cfg.State, "samba"), extra: cfg.Extra, mount: cfg.Mount}
	if g.shares, err = newShares(filepath.Join(cfg.State, "shares.json"), g.store, smb, g.clock, g.audit, cfg.Mount); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile("/usr/share/immuti/notice"); err == nil {
		g.notice = strings.TrimSpace(string(b))
	}
	g.refreshPool()
	if g.pool.Exists {
		if err := g.attach(); err != nil {
			log.Printf("attach: %v", err)
			g.audit.Append(Event{Kind: "worm.failed", Severity: "critical", Actor: "system", Msg: "WORM-Schutz ist nicht aktiv, S3 nimmt keine Daten an: " + err.Error()})
		}
	}
	return g, nil
}

// attach prepares directories on a freshly opened pool.
func (g *Guard) attach() error {
	sys := filepath.Join(g.cfg.Mount, kindSystem)
	idx := filepath.Join(sys, "app")
	if err := os.MkdirAll(idx, 0o750); err != nil {
		return err
	}
	if err := os.Chown(idx, g.uid, g.gid); err != nil {
		return err
	}
	s, err := NewSealer(filepath.Join(g.cfg.Mount, kindS3), g.gid, g.clock.Now)
	if err != nil {
		return err
	}
	g.mu.Lock()
	old := g.seal
	g.seal = s
	g.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

func (g *Guard) sealer() (*Sealer, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seal == nil {
		return nil, errf(CodeState, "Es ist noch kein Speicherpool eingerichtet")
	}
	return g.seal, nil
}

func (g *Guard) refreshPool() PoolStatus {
	g.poolMu.Lock()
	defer g.poolMu.Unlock()
	st := g.store.Status()
	g.mu.Lock()
	old := g.pool
	g.pool = st
	g.mu.Unlock()
	if old.State != "" && old.State != st.State && st.Exists {
		sev := "critical"
		if st.State == "ONLINE" {
			sev = "info"
		}
		var bad []string
		for _, v := range st.Vdevs {
			if v.Leaf && v.State != "ONLINE" && v.State != "AVAIL" && v.State != "INUSE" {
				bad = append(bad, v.Name+" ("+v.State+")")
			}
		}
		msg := "Speicherpool wechselt von " + old.State + " zu " + st.State
		if len(bad) > 0 {
			msg += ": " + strings.Join(bad, ", ")
		}
		g.audit.Append(Event{Kind: "pool.state", Severity: sev, Actor: "system", Msg: msg})
	}
	return st
}

type handler func(body []byte) (any, error)

func h[Req any, Resp any](fn func(Req) (Resp, error)) handler {
	return func(b []byte) (any, error) {
		var r Req
		if len(b) > 0 {
			if err := json.Unmarshal(b, &r); err != nil {
				return nil, errf(CodeInvalid, "ungültige Anfrage")
			}
		}
		return fn(r)
	}
}

type none struct{}

func do[Req any](fn func(Req) error) handler {
	return h(func(r Req) (none, error) { return none{}, fn(r) })
}

func (g *Guard) handlers() map[string]handler {
	denied := func(actor, what string, err error) {
		if IsCode(err, CodeLocked) {
			g.audit.Append(Event{Kind: "worm.denied", Severity: "warning", Actor: actor, Msg: what + " abgelehnt: " + err.Error()})
		}
	}
	return map[string]handler{
		"Status": h(func(none) (SystemStatus, error) {
			host, _ := os.Hostname()
			g.mu.Lock()
			p, worm := g.pool, g.seal != nil
			g.mu.Unlock()
			return SystemStatus{WORM: worm, Notice: g.notice, Version: g.cfg.Version, Hostname: host, Pool: p, Clock: g.clock.Status(), Update: g.upd.status(),
				Dev: g.cfg.Dev, Uptime: int64(g.clock.boottime().Seconds())}, nil
		}),
		"Now": h(func(none) (ClockStatus, error) {
			st := g.clock.Status()
			st.Wall = g.clock.Ahead()
			return st, nil
		}),
		"Disks": h(func(none) ([]Disk, error) {
			g.mu.Lock()
			p := g.pool
			g.mu.Unlock()
			return listDisks(p, &g.smart)
		}),

		"PoolCreate": h(func(s PoolSpec) (PoolCreateResp, error) {
			key, err := g.store.Create(s)
			if err != nil {
				return PoolCreateResp{}, err
			}
			g.refreshPool()
			if err := g.attach(); err != nil {
				return PoolCreateResp{}, err
			}
			g.audit.Append(Event{Kind: "pool.create", Actor: s.Actor, Msg: "Speicherpool angelegt (" + s.Level + ")", Data: map[string]any{"disks": s.Data}})
			return PoolCreateResp{key}, nil
		}),
		"PoolImport": do(func(r struct{ Key, Actor string }) error {
			if err := g.store.Import(strings.ToLower(strings.TrimSpace(r.Key))); err != nil {
				return err
			}
			g.refreshPool()
			if err := g.attach(); err != nil {
				return err
			}
			if err := g.shares.adopt(); err != nil {
				return err
			}
			return g.audit.Append(Event{Kind: "pool.import", Severity: "warning", Actor: r.Actor, Msg: "Vorhandener Speicherpool importiert"})
		}),
		"PoolReplace": do(func(r ReplaceReq) error {
			if err := g.store.Replace(r.Old, r.New); err != nil {
				return err
			}
			g.refreshPool()
			return g.audit.Append(Event{Kind: "pool.replace", Severity: "warning", Actor: r.Actor, Msg: "Datenträger " + r.Old + " wird durch " + r.New + " ersetzt"})
		}),
		"PoolAddSpare": do(func(r ReplaceReq) error {
			if err := g.store.AddSpare(r.New); err != nil {
				return err
			}
			g.refreshPool()
			return g.audit.Append(Event{Kind: "pool.spare", Actor: r.Actor, Msg: "Hot-Spare " + r.New + " hinzugefügt"})
		}),
		"PoolScrub": do(func(r NameReq) error {
			if err := g.store.Scrub(); err != nil {
				return err
			}
			return g.audit.Append(Event{Kind: "pool.scrub", Actor: r.Actor, Msg: "Konsistenzprüfung gestartet"})
		}),

		"BucketCreate": do(func(r NameReq) error {
			if _, err := g.sealer(); err != nil {
				return err
			}
			if !ValidName(r.Name) {
				return errf(CodeInvalid, "ungültiger Bucket-Name")
			}
			if err := g.store.CreateDataset(kindS3, r.Name, r.Quota); err != nil {
				return err
			}
			if err := os.Chown(filepath.Join(g.cfg.Mount, kindS3, r.Name), g.uid, g.gid); err != nil {
				return err
			}
			return g.audit.Append(Event{Kind: "bucket.create", Actor: r.Actor, Msg: "Bucket " + r.Name + " angelegt"})
		}),
		"BucketDestroy": do(func(r NameReq) error {
			s, err := g.sealer()
			if err != nil {
				return err
			}
			if !ValidName(r.Name) {
				return errf(CodeInvalid, "ungültiger Bucket-Name")
			}
			empty, err := s.Empty(r.Name)
			if err != nil {
				return err
			}
			if !empty {
				g.audit.Append(Event{Kind: "bucket.delete.denied", Severity: "warning", Actor: r.Actor, Msg: "Löschen des Buckets " + r.Name + " abgelehnt: Bucket enthält Daten"})
				return errf(CodeLocked, "Bucket enthält noch Daten")
			}
			if err := g.store.DestroyDataset(kindS3, r.Name); err != nil {
				return err
			}
			return g.audit.Append(Event{Kind: "bucket.delete", Severity: "warning", Actor: r.Actor, Msg: "Leeren Bucket " + r.Name + " gelöscht"})
		}),
		"BucketQuota": do(func(r NameReq) error { return g.store.SetQuota(kindS3, r.Name, r.Quota) }),
		"BucketUsage": h(func(r NameReq) (Usage, error) { return g.store.Usage(kindS3, r.Name) }),
		"BucketList":  h(func(none) ([]string, error) { return g.store.List(kindS3) }),

		"Seal": do(func(r SealReq) error {
			s, err := g.sealer()
			if err != nil {
				return err
			}
			return s.Seal(r.Paths, r.Retention)
		}),
		"Extend": do(func(r SealReq) error {
			s, err := g.sealer()
			if err != nil {
				return err
			}
			err = s.Extend(r.Paths, r.Retention)
			denied("s3", "Änderung der Aufbewahrung", err)
			return err
		}),
		"Hold": do(func(r HoldReq) error {
			s, err := g.sealer()
			if err != nil {
				return err
			}
			return s.SetHold(r.Paths, r.Hold)
		}),
		"Remove": do(func(r RemoveReq) error {
			s, err := g.sealer()
			if err != nil {
				return err
			}
			err = s.Remove(r.Paths)
			if len(r.Paths) > 0 {
				denied(r.Actor, "Löschen in Bucket "+strings.SplitN(r.Paths[0], "/", 2)[0], err)
			}
			return err
		}),
		"Inspect": h(func(r SealReq) (InspectResp, error) {
			s, err := g.sealer()
			if err != nil {
				return InspectResp{}, err
			}
			l, err := s.Inspect(r.Paths)
			return InspectResp{l}, err
		}),

		"ShareCreate": do(func(r ShareReq) error {
			if _, err := g.sealer(); err != nil {
				return err
			}
			return g.shares.Create(r)
		}),
		"ShareUpdate":    do(g.shares.Update),
		"ShareDelete":    do(g.shares.Delete),
		"ShareList":      h(func(none) ([]Share, error) { return g.shares.List() }),
		"SnapshotCreate": h(g.shares.SnapshotNow),
		"SnapshotList":   h(func(r NameReq) ([]Snapshot, error) { return g.store.Snapshots(r.Name) }),
		"SnapshotExtend": do(g.shares.ExtendSnapshot),
		"SnapshotDelete": do(g.shares.DeleteSnapshot),
		"RecoveryCreate": h(g.shares.CreateRecovery),
		"RecoveryDelete": do(g.shares.DeleteRecovery),
		"RecoveryList":   h(func(none) ([]Recovery, error) { return g.shares.Recoveries(), nil }),

		"AuditAppend": do(g.audit.Append),
		"AuditRead":   h(g.audit.Read),
		"AuditVerify": h(func(none) (AuditVerifyResp, error) { return g.audit.Verify(), nil }),
		"AccessAppend": do(func(r struct{ Lines []string }) error {
			if _, err := g.sealer(); err != nil {
				return err
			}
			return g.access.Append(r.Lines)
		}),
		"AccessTail": h(func(q AuditQuery) ([]string, error) { return g.access.Tail(min(max(q.Limit, 1), 2000), q.Text), nil }),

		"NetGet": h(func(none) (NetStatus, error) {
			return NetStatus{Config: loadNet(g.netFile()), Interfaces: listIfaces()}, nil
		}),
		"NetSet": do(func(r struct {
			Config NetConfig
			Actor  string
		}) error {
			if err := validateNet(r.Config); err != nil {
				return err
			}
			g.netMu.Lock()
			defer g.netMu.Unlock()
			b, _ := json.MarshalIndent(r.Config, "", " ")
			if err := atomicWrite(g.netFile(), b, 0o600); err != nil {
				return err
			}
			g.audit.Append(Event{Kind: "network", Severity: "warning", Actor: r.Actor, Msg: "Netzwerkkonfiguration geändert"})
			if g.cfg.Dev {
				return nil
			}
			return applyNet(r.Config)
		}),
		"Power": do(func(r NameReq) error {
			if r.Name != "reboot" && r.Name != "poweroff" {
				return errf(CodeInvalid, "unbekannte Aktion")
			}
			g.audit.Append(Event{Kind: "power", Severity: "warning", Actor: r.Actor, Msg: map[string]string{"reboot": "Neustart", "poweroff": "Herunterfahren"}[r.Name] + " angefordert"})
			if g.cfg.Dev {
				return nil
			}
			_, err := run(30*time.Second, "systemctl", "--no-block", r.Name)
			return err
		}),
	}
}

func (g *Guard) netFile() string { return filepath.Join(g.cfg.State, "network.json") }

func writeErr(w http.ResponseWriter, err error) {
	e, ok := err.(*Error)
	if !ok {
		e = &Error{CodeInternal, err.Error()}
	}
	w.WriteHeader(http.StatusConflict)
	json.NewEncoder(w).Encode(e)
}

// Serve runs until ctx ends.
func (g *Guard) Serve(ctx context.Context) error {
	hs := g.handlers()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /rpc/{name}", func(w http.ResponseWriter, r *http.Request) {
		fn := hs[r.PathValue("name")]
		if fn == nil {
			writeErr(w, errf(CodeInvalid, "unbekannte Methode"))
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
		if err != nil {
			writeErr(w, err)
			return
		}
		res, err := fn(b)
		if err != nil {
			writeErr(w, err)
			return
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /update", func(w http.ResponseWriter, r *http.Request) {
		if !g.upMu.TryLock() {
			writeErr(w, errf(CodeState, "Es läuft bereits ein Update"))
			return
		}
		defer g.upMu.Unlock()
		actor := r.Header.Get("X-Actor")
		m, err := g.upd.install(r.Body)
		if err != nil {
			g.audit.Append(Event{Kind: "update.rejected", Severity: "warning", Actor: actor, Msg: "Update abgelehnt: " + err.Error()})
			// Clients see the reason only when their upload was read to the end.
			io.CopyN(io.Discard, r.Body, 8<<30)
			writeErr(w, err)
			return
		}
		g.audit.Append(Event{Kind: "update.installed", Severity: "warning", Actor: actor, Msg: "Update " + m.Version + " installiert, aktiv nach Neustart"})
		json.NewEncoder(w).Encode(map[string]string{"version": m.Version})
	})

	if err := os.MkdirAll(filepath.Dir(g.cfg.Socket), 0o755); err != nil {
		return err
	}
	os.Remove(g.cfg.Socket)
	ln, err := net.Listen("unix", g.cfg.Socket)
	if err != nil {
		return err
	}
	os.Chown(g.cfg.Socket, 0, g.gid)
	os.Chmod(g.cfg.Socket, 0o660)

	if !g.cfg.Dev {
		if err := applyNet(loadNet(g.netFile())); err != nil {
			log.Printf("network: %v", err)
		}
		go g.watchSMBAudit(ctx)
	}
	done := make(chan struct{})
	go func() { g.clock.Run(ctx); close(done) }()
	every := 15 * time.Second
	if g.cfg.Dev {
		every = 3 * time.Second
	}
	go g.shares.Run(ctx, every)
	go g.poolLoop(ctx)
	g.audit.Append(Event{Kind: "system.start", Actor: "system", Msg: "Immuti " + g.cfg.Version + " gestartet"})
	notifyReady()

	srv := &http.Server{Handler: mux}
	go func() { <-ctx.Done(); srv.Close() }()
	err = srv.Serve(&peerListener{ln, map[uint32]bool{0: true, uint32(g.uid): true}})
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (g *Guard) poolLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	last := g.clock.Now()
	if b, err := os.ReadFile(filepath.Join(g.cfg.State, "scrub")); err == nil {
		if x, err := time.Parse(time.RFC3339, string(b)); err == nil {
			last = x
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p := g.refreshPool()
		// Weekly consistency check of every block on the pool.
		if now := g.clock.Now(); p.Exists && now.Sub(last) > 7*24*time.Hour {
			last = now
			atomicWrite(filepath.Join(g.cfg.State, "scrub"), []byte(now.UTC().Format(time.RFC3339)), 0o600)
			if err := g.store.Scrub(); err == nil {
				g.audit.Append(Event{Kind: "pool.scrub", Actor: "system", Msg: "Wöchentliche Konsistenzprüfung gestartet"})
			}
		}
	}
}

// watchSMBAudit follows Samba's audit module: every operation goes to the
// access log, contacts with decoy shares raise an alarm.
func (g *Guard) watchSMBAudit(ctx context.Context) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-o", "cat", "-t", "smbd_audit")
		out, err := cmd.StdoutPipe()
		if err == nil && cmd.Start() == nil {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				g.smbLine(sc.Text())
			}
			cmd.Wait()
		}
		time.Sleep(2 * time.Second)
	}
}

func (g *Guard) smbLine(l string) {
	if _, err := g.sealer(); err == nil {
		g.access.Append([]string{g.clock.Now().UTC().Format(time.RFC3339) + " smb " + l})
	}
	f := strings.Split(l, "|")
	if len(f) < 5 {
		return
	}
	who, src, share, op, res := f[0], f[1], f[2], f[3], f[4]
	if g.shares.isHoneypot(share) {
		g.audit.Append(Event{Kind: "honeypot", Severity: "critical", Actor: who, Source: src, Msg: "Zugriff auf Köder-Freigabe " + share + " (" + op + ")"})
	} else if op == "connect" {
		sev := "info"
		if !strings.HasPrefix(res, "ok") {
			sev = "warning"
		}
		g.audit.Append(Event{Kind: "smb.connect", Severity: sev, Actor: who, Source: src, Msg: "SMB-Verbindung zu " + share + ": " + res})
	}
}

// peerListener accepts only connections of the expected local accounts.
type peerListener struct {
	net.Listener
	uids map[uint32]bool
}

func (p *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ok := false
		if raw, err := c.(*net.UnixConn).SyscallConn(); err == nil {
			raw.Control(func(fd uintptr) {
				if cr, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
					ok = p.uids[cr.Uid]
				}
			})
		}
		if ok {
			return c, nil
		}
		c.Close()
	}
}

func notifyReady() {
	if s := os.Getenv("NOTIFY_SOCKET"); s != "" {
		if c, err := net.Dial("unixgram", s); err == nil {
			c.Write([]byte("READY=1"))
			c.Close()
		}
	}
}
