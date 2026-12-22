package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"immuti/internal/guard"
)

// Alert is a condition that is currently true.
type Alert struct {
	ID       string    `json:"id"`
	Severity string    `json:"severity"`
	Msg      string    `json:"msg"`
	Since    time.Time `json:"since"`
}

type alerts struct {
	mu     sync.Mutex
	active map[string]*Alert
}

func (a *alerts) list() []Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []Alert{}
	for _, x := range a.active {
		out = append(out, *x)
	}
	return out
}

// stateText translates ZFS states for people who do not know ZFS.
func stateText(s string) string {
	if t := map[string]string{
		"DEGRADED": "eingeschränkt",
		"FAULTED":  "ausgefallen",
		"OFFLINE":  "abgeschaltet",
		"REMOVED":  "entfernt",
		"UNAVAIL":  "nicht erreichbar",
	}[s]; t != "" {
		return t + " (" + s + ")"
	}
	return s
}

func diskName(p string) string { return strings.TrimSuffix(filepath.Base(p), "-part1") }

// conditions derives all present alert conditions.
func conditions(st guard.SystemStatus, disks []guard.Disk, c AlertConfig) map[string]Alert {
	m := map[string]Alert{}
	add := func(id, sev, f string, a ...any) { m[id] = Alert{ID: id, Severity: sev, Msg: fmt.Sprintf(f, a...)} }
	if st.Notice != "" {
		add("notice", "warning", "%s", st.Notice)
	}
	p := st.Pool
	if p.Exists && p.State != "ONLINE" {
		add("pool", "critical", "Speicherpool ist %s", stateText(p.State))
	}
	if p.Exists && !st.WORM {
		add("locked", "critical", "Speicherpool ist gesperrt. Bitte unter Speicher mit dem Wiederherstellungsschlüssel entsperren")
	}
	for _, v := range p.Vdevs {
		if !v.Leaf {
			continue
		}
		switch v.State {
		case "ONLINE", "AVAIL", "INUSE":
			if n := v.Read + v.Write + v.Cksum; n > 0 {
				add("vdev-err-"+v.Name, "warning", "Datenträger %s meldet %d Fehler", diskName(v.Name), n)
			}
		default:
			add("vdev-"+v.Name, "critical", "Datenträger %s ist %s", diskName(v.Name), stateText(v.State))
		}
	}
	if p.Size > 0 {
		pct := int(p.Used * 100 / p.Size)
		if pct >= c.CapacityCrit {
			add("capacity", "critical", "Speicher ist zu %d %% belegt", pct)
		} else if pct >= c.CapacityWarn {
			add("capacity", "warning", "Speicher ist zu %d %% belegt", pct)
		}
	}
	if !st.Dev && !st.Clock.Synced && st.Uptime > 600 {
		add("clock", "warning", "Keine NTS-Zeitsynchronisation. Sperrfristen laufen sicher weiter, können sich nach Neustarts aber verlängern")
	}
	for _, d := range disks {
		if d.Smart == nil || !d.Smart.Available {
			continue
		}
		if !d.Smart.Passed {
			add("smart-"+d.Dev, "critical", "SMART meldet Ausfall von %s (%s)", d.Dev, d.Serial)
		} else if d.Smart.Pending > 0 || d.Smart.Reallocated > 0 {
			add("smart-"+d.Dev, "warning", "SMART meldet defekte Sektoren auf %s (%s)", d.Dev, d.Serial)
		}
	}
	return m
}

func (a *alerts) apply(now map[string]Alert, log func(guard.Event)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, x := range now {
		old := a.active[id]
		if old != nil && old.Severity == x.Severity {
			old.Msg = x.Msg
			continue
		}
		x.Since = time.Now().UTC()
		a.active[id] = &x
		log(guard.Event{Kind: "alert.raised", Severity: x.Severity, Actor: "system", Msg: x.Msg})
	}
	for id, x := range a.active {
		if _, ok := now[id]; !ok {
			delete(a.active, id)
			log(guard.Event{Kind: "alert.cleared", Severity: "info", Actor: "system", Msg: "Behoben: " + x.Msg})
		}
	}
}

var sevRank = map[string]int{"info": 0, "warning": 1, "critical": 2}

func validateAlerts(c *AlertConfig) error {
	bad := func(m string) error { return &guard.Error{Code: guard.CodeInvalid, Msg: m} }
	if c.CapacityWarn < 1 || c.CapacityCrit > 99 || c.CapacityWarn >= c.CapacityCrit {
		return bad("Die Warnschwelle muss unter der kritischen Schwelle liegen (1 bis 99 %)")
	}
	if _, ok := sevRank[c.MinSeverity]; !ok {
		return bad("unbekannter Schweregrad")
	}
	if c.Syslog.Addr != "" {
		if _, _, err := net.SplitHostPort(c.Syslog.Addr); err != nil {
			return bad("Syslog-Ziel bitte als host:port angeben")
		}
		if p := c.Syslog.Proto; p != "udp" && p != "tcp" && p != "tls" {
			return bad("Syslog-Protokoll muss udp, tcp oder tls sein")
		}
	}
	if c.Webhook.URL != "" {
		if u, err := url.Parse(c.Webhook.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			return bad("Der Webhook braucht eine https-Adresse")
		}
	}
	if m := c.Mail; m.Host != "" {
		if m.From == "" || m.To == "" || strings.ContainsAny(m.From+m.To+m.Host, "\r\n") || m.Port < 1 || m.Port > 65535 || (m.TLS != "starttls" && m.TLS != "tls") {
			return bad("E-Mail-Einstellungen sind unvollständig")
		}
	}
	return nil
}

func sendSyslog(c AlertConfig, evs []guard.Event) error {
	d := &net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	var err error
	if c.Syslog.Proto == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", c.Syslog.Addr, &tls.Config{MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.Dial(c.Syslog.Proto, c.Syslog.Addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	host, _ := os.Hostname()
	for _, e := range evs {
		pri := 13*8 + map[string]int{"info": 6, "warning": 4, "critical": 2}[e.Severity] // facility "log audit"
		j, _ := json.Marshal(e)
		m := fmt.Sprintf("<%d>1 %s %s immuti - %s - %s", pri, e.Time.Format(time.RFC3339Nano), host, strings.ReplaceAll(e.Kind, " ", "_"), j)
		if c.Syslog.Proto != "udp" {
			m = fmt.Sprintf("%d %s", len(m), m) // RFC 6587 octet counting
		}
		if _, err := conn.Write([]byte(m)); err != nil {
			return err
		}
	}
	return nil
}

var hookClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func sendWebhook(c AlertConfig, e guard.Event) error {
	host, _ := os.Hostname()
	b, _ := json.Marshal(map[string]any{"host": host, "text": "[" + e.Severity + "] " + host + ": " + e.Msg, "event": e})
	req, err := http.NewRequest("POST", c.Webhook.URL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Webhook.Secret != "" {
		h := hmac.New(sha256.New, []byte(c.Webhook.Secret))
		h.Write(b)
		req.Header.Set("X-Immuti-Signature", "sha256="+hex.EncodeToString(h.Sum(nil)))
	}
	res, err := hookClient.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("Webhook antwortet mit Status %d", res.StatusCode)
	}
	return nil
}

func sendMail(c AlertConfig, evs []guard.Event) error {
	m := c.Mail
	addr := net.JoinHostPort(m.Host, fmt.Sprint(m.Port))
	tc := &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	if m.TLS == "tls" {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return err
	}
	if m.TLS == "starttls" {
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if m.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", m.User, m.Pass, m.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(m.From); err != nil {
		return err
	}
	to := strings.FieldsFunc(m.To, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	for _, t := range to {
		if err := cl.Rcpt(t); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: [Immuti %s] %d Meldung(en)\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		m.From, strings.Join(to, ", "), host, len(evs), time.Now().Format(time.RFC1123Z))
	for _, e := range evs {
		fmt.Fprintf(w, "%s  %-8s  %s\r\n", e.Time.Format(time.RFC3339), e.Severity, strings.NewReplacer("\r", " ", "\n", " ").Replace(e.Msg))
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// forward delivers new audit events. A failed target is retried with the next
// round because the position only advances after success.
func (a *App) forward() {
	var c AlertConfig
	var last int64
	a.state.view(func(s *State) { c, last = s.Alerts, s.LastSent })
	if a.sent > last {
		last = a.sent
	}
	var evs []guard.Event
	if err := a.guard.Call("AuditRead", guard.AuditQuery{After: max(last, 1), Limit: 1000}, &evs); err != nil || len(evs) == 0 {
		return
	}
	for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
		evs[i], evs[j] = evs[j], evs[i]
	}
	var important []guard.Event
	for _, e := range evs {
		if sevRank[e.Severity] >= sevRank[c.MinSeverity] {
			important = append(important, e)
		}
	}
	var err error
	if c.Syslog.Addr != "" {
		err = sendSyslog(c, evs)
	}
	if err == nil && c.Webhook.URL != "" {
		for _, e := range important {
			if err = sendWebhook(c, e); err != nil {
				break
			}
		}
	}
	if err == nil && c.Mail.Host != "" && len(important) > 0 {
		err = sendMail(c, important)
	}
	if err != nil {
		a.sendFails++
		if a.sendFails < 60 { // give up on a batch after about ten minutes
			if a.sendFails == 1 {
				log.Printf("alert delivery: %v", err)
			}
			return
		}
	}
	a.sendFails = 0
	a.sent = evs[len(evs)-1].Seq
	if time.Since(a.sentSaved) > time.Minute || len(important) > 0 {
		a.sentSaved = time.Now()
		a.state.update(func(s *State) error { s.LastSent = a.sent; return nil })
	}
}
