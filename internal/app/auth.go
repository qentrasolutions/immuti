package app

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"

	"immuti/internal/guard"
)

type session struct {
	user    string
	started time.Time
	seen    time.Time
}

type failure struct {
	n     int
	until time.Time
	last  time.Time
}

type pendingAdmin struct {
	user, hash, totp, tok string
	at                    time.Time
}

const (
	cookieName  = "__Host-immuti"
	sessionIdle = 30 * time.Minute
	sessionMax  = 10 * time.Hour
)

var userRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{2,31}$`)

func invalid(m string) error { return &guard.Error{Code: guard.CodeInvalid, Msg: m} }

// identity is the authenticated caller.
type identity struct {
	Name  string   `json:"name"`
	Roles []string `json:"roles"`
	Token bool     `json:"token"`
}

func (i *identity) has(roles ...string) bool {
	for _, r := range roles {
		if slices.Contains(i.Roles, r) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (a *App) setupFile() string { return filepath.Join(a.cfg.State, "setup-token") }

func (a *App) hasUsers() bool {
	n := 0
	a.state.view(func(s *State) { n = len(s.Users) })
	return n > 0
}

// initSetup creates the one-time code that is shown on the local console.
func (a *App) initSetup() error {
	if a.hasUsers() {
		os.Remove(a.setupFile())
		return nil
	}
	if b, err := os.ReadFile(a.setupFile()); err == nil && len(b) >= 10 {
		a.setupTok = strings.TrimSpace(string(b))
		return nil
	}
	t := strings.ToUpper(randomHex(6))
	a.setupTok = t[:4] + "-" + t[4:8] + "-" + t[8:]
	return writeSync(a.setupFile(), []byte(a.setupTok+"\n"))
}

// setupCode returns the code that currently allows creating an administrator.
func (a *App) setupCode() string {
	if !a.hasUsers() {
		return a.setupTok
	}
	if a.cfg.ResetTok != "" {
		if st, err := os.Stat(a.cfg.ResetTok); err == nil && time.Since(st.ModTime()) < 30*time.Minute {
			b, _ := os.ReadFile(a.cfg.ResetTok)
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

func (a *App) throttle(keys ...string) error {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	for _, k := range keys {
		if f := a.fails[k]; f != nil && time.Now().Before(f.until) {
			return &guard.Error{Code: "throttled", Msg: "Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen"}
		}
	}
	return nil
}

func (a *App) failed(limit int, key string) {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	f := a.fails[key]
	if f == nil || time.Since(f.last) > time.Hour {
		f = &failure{}
		a.fails[key] = f
	}
	f.n++
	f.last = time.Now()
	if f.n >= limit {
		f.until = time.Now().Add(min(time.Duration(1<<min(f.n-limit, 6))*time.Minute, 30*time.Minute))
	}
}

func (a *App) succeeded(keys ...string) {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	for _, k := range keys {
		delete(a.fails, k)
	}
}

func checkNewPassword(p string) error {
	if len(p) < 12 || len(p) > 256 {
		return invalid("Das Kennwort braucht mindestens 12 Zeichen")
	}
	return nil
}

type enrollment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
	QR     string `json:"qr"`
}

func enroll(user, secret string) enrollment {
	host, _ := os.Hostname()
	uri := "otpauth://totp/" + url.PathEscape("Immuti "+host+":"+user) + "?secret=" + secret + "&issuer=" + url.QueryEscape("Immuti "+host)
	png, _ := qrcode.Encode(uri, qrcode.Medium, 220)
	return enrollment{secret, uri, "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)}
}

func (a *App) startSession(w http.ResponseWriter, user string) {
	t := randomHex(32)
	a.sessMu.Lock()
	a.sessions[hashToken(t)] = &session{user, time.Now(), time.Now()}
	a.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: t, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (a *App) dropSessions(user string) {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	for k, s := range a.sessions {
		if s.user == user {
			delete(a.sessions, k)
		}
	}
}

func (a *App) expireSessions() {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	for k, s := range a.sessions {
		if time.Since(s.seen) > sessionIdle || time.Since(s.started) > sessionMax {
			delete(a.sessions, k)
		}
	}
	for k, f := range a.fails {
		if time.Since(f.last) > 2*time.Hour {
			delete(a.fails, k)
		}
	}
}

func (a *App) identify(r *http.Request) *identity {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		h := hashToken(t)
		var id *identity
		a.state.view(func(s *State) {
			for _, x := range s.Tokens {
				if x.Hash != h || time.Now().After(x.Expires) {
					continue
				}
				// A token never has more rights than its owner has now.
				u := s.user(x.Owner)
				if u == nil || u.Disabled {
					return
				}
				id = &identity{Name: x.Owner + "/" + x.Name, Token: true}
				for _, ro := range x.Roles {
					if slices.Contains(u.Roles, ro) {
						id.Roles = append(id.Roles, ro)
					}
				}
			}
		})
		return id
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	a.sessMu.Lock()
	s := a.sessions[hashToken(c.Value)]
	if s != nil && (time.Since(s.seen) > sessionIdle || time.Since(s.started) > sessionMax) {
		s = nil
	}
	name := ""
	if s != nil {
		// The dashboard polls; only real activity keeps a session alive.
		if r.Header.Get("X-Background") == "" {
			s.seen = time.Now()
		}
		name = s.user
	}
	a.sessMu.Unlock()
	if name == "" {
		return nil
	}
	var id *identity
	a.state.view(func(st *State) {
		if u := st.user(name); u != nil && !u.Disabled {
			id = &identity{Name: u.Name, Roles: slices.Clone(u.Roles)}
		}
	})
	return id
}

type loginReq struct {
	User        string `json:"user"`
	Password    string `json:"password"`
	Code        string `json:"code"`
	NewPassword string `json:"new_password"`
}

func (a *App) login(w http.ResponseWriter, r *http.Request, in loginReq) (any, error) {
	ip := clientIP(r)
	in.User = strings.ToLower(strings.TrimSpace(in.User))
	kIP, kUser := "ip:"+ip, "user:"+in.User+"@"+ip
	if err := a.throttle(kIP, kUser); err != nil {
		return nil, err
	}
	var u *User
	a.state.view(func(s *State) {
		if x := s.user(in.User); x != nil {
			c := *x
			u = &c
		}
	})
	fail := func(why string) (any, error) {
		a.failed(20, kIP)
		a.failed(5, kUser)
		a.alarm(guard.Event{Kind: "login.failed", Severity: "warning", Actor: in.User, Source: ip, Msg: "Anmeldung fehlgeschlagen (" + why + ")"})
		return nil, &guard.Error{Code: "auth", Msg: "Benutzername, Kennwort oder Code ist falsch"}
	}
	if u == nil {
		checkHash(in.Password, "AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") // same duration
		return fail("Benutzer")
	}
	if !checkHash(in.Password, u.Hash) {
		return fail("Kennwort")
	}
	if u.Disabled {
		return fail("gesperrt")
	}
	if u.MustEnroll && in.Code == "" {
		if u.TOTP == "" {
			u.TOTP = newTOTP()
			if err := a.state.update(func(s *State) error { s.user(u.Name).TOTP = u.TOTP; return nil }); err != nil {
				return nil, err
			}
		}
		return map[string]any{"enroll": enroll(u.Name, u.TOTP)}, nil
	}
	if in.Code == "" {
		return map[string]any{"need_code": true}, nil
	}
	if u.MustEnroll {
		if err := checkNewPassword(in.NewPassword); err != nil {
			return nil, err
		}
		if in.NewPassword == in.Password {
			return nil, invalid("Bitte ein neues Kennwort wählen")
		}
	}
	ok := false
	err := a.state.update(func(s *State) error {
		x := s.user(u.Name)
		if x == nil {
			return invalid("Benutzer nicht gefunden")
		}
		step, good := checkTOTP(x.TOTP, in.Code, x.LastStep, time.Now())
		if !good {
			return nil
		}
		ok = true
		x.LastStep, x.LastLogin = step, time.Now().UTC()
		if x.MustEnroll {
			x.MustEnroll, x.Hash = false, hashPassword(in.NewPassword)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		return fail("Code")
	}
	a.succeeded(kUser)
	a.startSession(w, u.Name)
	a.guard.Log(guard.Event{Kind: "login", Actor: u.Name, Source: ip, Msg: "Anmeldung an der Web-Konsole"})
	return map[string]any{"ok": true}, nil
}

type setupReq struct {
	Token    string `json:"token"`
	User     string `json:"user"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (a *App) checkSetupToken(r *http.Request, t string) error {
	k := "setup:" + clientIP(r)
	if err := a.throttle(k); err != nil {
		return err
	}
	norm := func(s string) string { return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", "")) }
	want := a.setupCode()
	if want == "" || hashToken(norm(t)) != hashToken(norm(want)) {
		a.failed(5, k)
		return invalid("Der Einrichtungscode ist falsch. Er steht auf dem Bildschirm des Servers")
	}
	return nil
}

func (a *App) setup(r *http.Request, in setupReq) (any, error) {
	if err := a.checkSetupToken(r, in.Token); err != nil {
		return nil, err
	}
	if !userRe.MatchString(in.User) {
		return nil, invalid("Benutzername: 3 bis 32 Zeichen, Kleinbuchstaben, Ziffern, Punkt, Bindestrich")
	}
	if err := checkNewPassword(in.Password); err != nil {
		return nil, err
	}
	exists := false
	a.state.view(func(s *State) { exists = s.user(in.User) != nil })
	if exists {
		return nil, invalid("Dieser Benutzername ist bereits vergeben")
	}
	p := &pendingAdmin{user: in.User, hash: hashPassword(in.Password), totp: newTOTP(), tok: in.Token, at: time.Now()}
	a.sessMu.Lock()
	a.pending = p
	a.sessMu.Unlock()
	return enroll(p.user, p.totp), nil
}

func (a *App) setupConfirm(w http.ResponseWriter, r *http.Request, in setupReq) (any, error) {
	if err := a.checkSetupToken(r, in.Token); err != nil {
		return nil, err
	}
	a.sessMu.Lock()
	p := a.pending
	a.sessMu.Unlock()
	if p == nil || time.Since(p.at) > 15*time.Minute {
		return nil, invalid("Bitte die Einrichtung von vorn beginnen")
	}
	step, ok := checkTOTP(p.totp, in.Code, 0, time.Now())
	if !ok {
		return nil, invalid("Der Code stimmt nicht. Bitte auch die Uhrzeit des Telefons prüfen")
	}
	if err := a.state.update(func(s *State) error {
		s.Users = append(s.Users, &User{Name: p.user, Hash: p.hash, TOTP: p.totp, LastStep: step, Roles: []string{RoleStorage, RoleSecurity}, Created: time.Now().UTC(), LastLogin: time.Now().UTC()})
		return nil
	}); err != nil {
		return nil, err
	}
	a.sessMu.Lock()
	a.pending = nil
	a.setupTok = randomHex(16)
	a.sessMu.Unlock()
	os.Remove(a.setupFile())
	if a.cfg.ResetTok != "" {
		os.Truncate(a.cfg.ResetTok, 0)
	}
	a.guard.Log(guard.Event{Kind: "user.create", Severity: "warning", Actor: "setup", Source: clientIP(r), Msg: "Administrator " + p.user + " über den Einrichtungscode angelegt"})
	a.startSession(w, p.user)
	return map[string]any{"ok": true}, nil
}
