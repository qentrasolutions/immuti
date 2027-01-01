package app

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"immuti/internal/guard"
	"immuti/internal/s3"
	"immuti/internal/web"
)

const maxJSON = 1 << 20

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func replyErr(w http.ResponseWriter, err error) {
	e, ok := err.(*guard.Error)
	if !ok {
		e = &guard.Error{Code: guard.CodeInternal, Msg: err.Error()}
	}
	st := map[string]int{guard.CodeInvalid: 400, "auth": 401, "forbidden": 403, guard.CodeLocked: 423, guard.CodeNotFound: 404, guard.CodeExists: 409, guard.CodeState: 409, "throttled": 429}[e.Code]
	if st == 0 {
		st = 500
	}
	reply(w, st, map[string]any{"error": e})
}

func decode[T any](w http.ResponseWriter, r *http.Request) (T, error) {
	var v T
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return v, invalid("Content-Type muss application/json sein")
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, invalid("Ungültige Anfrage: " + err.Error())
	}
	return v, nil
}

type call struct {
	r  *http.Request
	w  http.ResponseWriter
	id *identity
}

func (c call) actor() string { return c.id.Name }

type none struct{}

var any3 = []string{RoleStorage, RoleSecurity, RoleAuditor}

func (a *App) webHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/setup", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]any{"needed": !a.hasUsers(), "reset": a.hasUsers() && a.setupCode() != "", "version": a.cfg.Version})
	})
	open := func(p string, fn func(http.ResponseWriter, *http.Request) (any, error)) {
		m.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			v, err := fn(w, r)
			if err != nil {
				replyErr(w, err)
				return
			}
			reply(w, 200, v)
		})
	}
	open("POST /api/v1/setup", func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[setupReq](w, r)
		if err != nil {
			return nil, err
		}
		return a.setup(r, in)
	})
	open("POST /api/v1/setup/confirm", func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[setupReq](w, r)
		if err != nil {
			return nil, err
		}
		return a.setupConfirm(w, r, in)
	})
	open("POST /api/v1/login", func(w http.ResponseWriter, r *http.Request) (any, error) {
		in, err := decode[loginReq](w, r)
		if err != nil {
			return nil, err
		}
		return a.login(w, r, in)
	})

	// on registers an authenticated route.
	on := func(p string, roles []string, fn func(call) (any, error)) {
		m.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			id := a.identify(r)
			if id == nil {
				replyErr(w, &guard.Error{Code: "auth", Msg: "Bitte anmelden"})
				return
			}
			// SameSite=Strict plus a custom header rules out cross-site requests.
			if r.Method != "GET" && !id.Token && r.Header.Get("X-Immuti") != "1" {
				replyErr(w, &guard.Error{Code: "forbidden", Msg: "Header X-Immuti fehlt"})
				return
			}
			if !id.has(roles...) {
				if r.Method != "GET" {
					a.alarm(guard.Event{Kind: "rbac.denied", Severity: "warning", Actor: id.Name, Source: clientIP(r), Msg: "Fehlende Berechtigung für " + r.Method + " " + r.URL.Path})
				}
				replyErr(w, &guard.Error{Code: "forbidden", Msg: "Dafür fehlt deinem Konto die Rolle " + strings.Join(roles, " oder ")})
				return
			}
			v, err := fn(call{r, w, id})
			if err != nil {
				replyErr(w, err)
				return
			}
			reply(w, 200, v)
		})
	}
	a.routes(on)

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		replyErr(w, &guard.Error{Code: guard.CodeNotFound, Msg: "Unbekannter API-Pfad"})
	})
	files := http.FileServerFS(web.Files())
	m.Handle("/", files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		m.ServeHTTP(w, r)
	})
}

func (a *App) s3store() (*s3.Store, error) {
	if s := a.store.Load(); s != nil {
		return s, nil
	}
	return nil, &guard.Error{Code: guard.CodeState, Msg: "Es ist noch kein Speicherpool eingerichtet"}
}

func mapS3(err error) error {
	switch err {
	case nil:
		return nil
	case s3.ErrNoBucket:
		return &guard.Error{Code: guard.CodeNotFound, Msg: "Bucket nicht gefunden"}
	case s3.ErrExists:
		return &guard.Error{Code: guard.CodeExists, Msg: "Der Bucket existiert bereits"}
	case s3.ErrNotEmpty:
		return &guard.Error{Code: guard.CodeLocked, Msg: "Der Bucket enthält noch Objekte und wird deshalb nicht gelöscht"}
	}
	if _, ok := err.(*guard.Error); !ok {
		return invalid(err.Error())
	}
	return err
}

type bucketView struct {
	s3.Bucket
	s3.Stats
	Usage guard.Usage `json:"usage"`
}

type bucketReq struct {
	Name     string `json:"name"`
	Lock     bool   `json:"object_lock"`
	Days     int    `json:"default_days"`
	KeepDays int    `json:"keep_days"`
	Quota    int64  `json:"quota"`
	Honeypot bool   `json:"honeypot"`
	Tenant   string `json:"tenant"`
}

type connReq struct {
	Name     string `json:"name"`         // of bucket and key
	Days     int    `json:"default_days"` // 0 when the program sets the lock itself
	KeepDays int    `json:"keep_days"`
	NoPurge  bool   `json:"no_purge"`
	Quota    int64  `json:"quota"`
}

type keyReq struct {
	Name        string   `json:"name"`
	Tenant      string   `json:"tenant"`
	Buckets     []string `json:"buckets"`
	Perm        string   `json:"perm"`
	AllowCreate bool     `json:"allow_create"`
	NoPurge     bool     `json:"no_purge"`
	Honeypot    bool     `json:"honeypot"`
	Disabled    bool     `json:"disabled"`
	ExpiresDays int      `json:"expires_days"`
}

func (k *keyReq) validate() error {
	if k.Name == "" || len(k.Name) > 64 || strings.ContainsAny(k.Name+k.Tenant, "\r\n") {
		return invalid("Bitte einen Namen mit höchstens 64 Zeichen angeben")
	}
	if k.Perm != "readwrite" && k.Perm != "readonly" && k.Perm != "writeonly" {
		return invalid("Unbekannte Berechtigung")
	}
	if len(k.Buckets) == 0 && !k.Honeypot {
		return invalid("Bitte mindestens einen Bucket auswählen")
	}
	for _, b := range k.Buckets {
		if b != "*" && !guard.ValidName(b) {
			return invalid("Ungültiger Bucket-Name " + b)
		}
	}
	if k.ExpiresDays < 0 || k.ExpiresDays > 3650 {
		return invalid("Gültigkeit muss zwischen 0 und 3650 Tagen liegen")
	}
	return nil
}

type userReq struct {
	Name     string   `json:"name"`
	Roles    []string `json:"roles"`
	Disabled bool     `json:"disabled"`
}

func validRoles(rs []string) error {
	if len(rs) == 0 {
		return invalid("Bitte mindestens eine Rolle wählen")
	}
	for _, r := range rs {
		if !slices.Contains(any3, r) {
			return invalid("Unbekannte Rolle " + r)
		}
	}
	return nil
}

// securityLeft makes sure somebody can still manage users.
func securityLeft(s *State) error {
	for _, u := range s.Users {
		if !u.Disabled && !u.MustEnroll && slices.Contains(u.Roles, RoleSecurity) {
			return nil
		}
	}
	return invalid("Mindestens ein aktives Konto braucht die Rolle Security-Admin")
}

type s3Settings struct {
	TLS12 bool `json:"tls12"`
}

var dnsRe = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*$`)

type routeFn func(p string, roles []string, fn func(call) (any, error))

func (a *App) routes(on routeFn) {
	storage, security := []string{RoleStorage}, []string{RoleSecurity}
	admins := []string{RoleStorage, RoleSecurity}
	audit := []string{RoleSecurity, RoleAuditor}
	log := func(c call, sev, kind, msg string) {
		a.guard.Log(guard.Event{Kind: kind, Severity: sev, Actor: c.actor(), Source: clientIP(c.r), Msg: msg})
	}
	name := func(c call) string { return c.r.PathValue("name") }

	// --- session ---
	on("GET /api/v1/me", any3, func(c call) (any, error) { return c.id, nil })
	on("POST /api/v1/logout", any3, func(c call) (any, error) {
		if k, err := c.r.Cookie(cookieName); err == nil {
			a.sessMu.Lock()
			delete(a.sessions, hashToken(k.Value))
			a.sessMu.Unlock()
		}
		http.SetCookie(c.w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
		return none{}, nil
	})
	on("POST /api/v1/me/password", any3, func(c call) (any, error) {
		in, err := decode[loginReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if c.id.Token {
			return nil, invalid("Nur in einer Browser-Sitzung möglich")
		}
		if err := checkNewPassword(in.NewPassword); err != nil {
			return nil, err
		}
		k := "pw:" + c.id.Name
		if err := a.throttle(k); err != nil {
			return nil, err
		}
		var h string
		a.state.view(func(s *State) { h = s.user(c.id.Name).Hash })
		if !checkHash(in.Password, h) {
			a.failed(5, k)
			return nil, invalid("Das bisherige Kennwort ist falsch")
		}
		nh := hashPassword(in.NewPassword)
		if err := a.state.update(func(s *State) error { s.user(c.id.Name).Hash = nh; return nil }); err != nil {
			return nil, err
		}
		a.dropSessions(c.id.Name)
		a.startSession(c.w, c.id.Name)
		log(c, "info", "user.password", "Eigenes Kennwort geändert")
		return none{}, nil
	})

	// --- monitoring ---
	on("GET /api/v1/status", any3, func(c call) (any, error) {
		st, disks := a.snapshotStatus()
		return map[string]any{"system": st, "disks": disks, "alerts": a.alerts.list(), "s3_address": a.cfg.S3}, nil
	})
	on("GET /api/v1/metrics", any3, func(c call) (any, error) { return a.met.get(c.r.URL.Query().Get("range") == "long"), nil })

	// --- pool ---
	on("GET /api/v1/disks", any3, func(c call) (any, error) {
		var d []guard.Disk
		return &d, a.guard.Call("Disks", nil, &d)
	})
	on("POST /api/v1/pool", storage, func(c call) (any, error) {
		in, err := decode[guard.PoolSpec](c.w, c.r)
		if err != nil {
			return nil, err
		}
		in.Actor = c.actor()
		var out guard.PoolCreateResp
		if err := a.guard.Call("PoolCreate", in, &out); err != nil {
			return nil, err
		}
		a.refresh()
		a.state.update(func(*State) error { return nil }) // writes the mirror copy
		return out, nil
	})
	on("POST /api/v1/pool/import", storage, func(c call) (any, error) {
		in, err := decode[struct {
			Key string `json:"key"`
		}](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if err := a.guard.Call("PoolImport", map[string]string{"key": in.Key, "actor": c.actor()}, nil); err != nil {
			return nil, err
		}
		a.refresh()
		if err := a.adoptKeys(); err != nil {
			return nil, err
		}
		return none{}, nil
	})
	on("POST /api/v1/pool/replace", storage, func(c call) (any, error) {
		in, err := decode[guard.ReplaceReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		in.Actor = c.actor()
		err = a.guard.Call("PoolReplace", in, nil)
		a.refresh()
		return none{}, err
	})
	on("POST /api/v1/pool/spare", storage, func(c call) (any, error) {
		in, err := decode[guard.ReplaceReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		in.Actor = c.actor()
		err = a.guard.Call("PoolAddSpare", in, nil)
		a.refresh()
		return none{}, err
	})
	on("POST /api/v1/pool/scrub", storage, func(c call) (any, error) {
		return none{}, a.guard.Call("PoolScrub", guard.NameReq{Actor: c.actor()}, nil)
	})

	// --- buckets ---
	on("GET /api/v1/buckets", any3, func(c call) (any, error) {
		out := []bucketView{}
		s := a.store.Load()
		if s == nil {
			return out, nil
		}
		for _, b := range s.Buckets() {
			v := bucketView{Bucket: b, Stats: s.Stats(b.Name)}
			a.guard.Call("BucketUsage", guard.NameReq{Name: b.Name}, &v.Usage)
			out = append(out, v)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out, nil
	})
	on("POST /api/v1/buckets", storage, func(c call) (any, error) {
		in, err := decode[bucketReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		if !guard.ValidName(in.Name) {
			return nil, invalid("Bucket-Name: 3 bis 63 Zeichen, Kleinbuchstaben, Ziffern, Punkt und Bindestrich")
		}
		if in.Quota < 0 {
			return nil, invalid("Ungültiges Limit")
		}
		b := s3.Bucket{Name: in.Name, ObjectLock: in.Lock, Quota: in.Quota, Honeypot: in.Honeypot, Tenant: in.Tenant}
		if in.Days > 0 {
			if err := s3.SetDefaultRetention(&b, guard.ModeCompliance, in.Days, false); err != nil {
				return nil, mapS3(err)
			}
		}
		if err := s3.SetKeepDays(&b, in.KeepDays); err != nil {
			return nil, mapS3(err)
		}
		return none{}, mapS3(s.CreateBucket(b, c.actor()))
	})
	on("PATCH /api/v1/buckets/{name}", storage, func(c call) (any, error) {
		in, err := decode[bucketReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		if in.Quota < 0 || in.Days < 0 {
			return nil, invalid("Ungültiger Wert")
		}
		sev, msg := "info", ""
		err = s.UpdateBucket(name(c), func(b *s3.Bucket) error {
			old := b.DefaultDays
			if b.Years {
				old *= 365
			}
			if in.Days != old {
				if in.Days < old {
					sev = "warning"
				}
				msg = "Standardaufbewahrung von " + b.Name + ": " + strconv.Itoa(old) + " auf " + strconv.Itoa(in.Days) + " Tage. Vorhandene Objekte behalten ihre Frist"
				mode := guard.ModeCompliance
				if in.Days == 0 {
					mode = ""
				}
				if err := s3.SetDefaultRetention(b, mode, in.Days, false); err != nil {
					return err
				}
			}
			if in.KeepDays != b.KeepDays {
				if in.KeepDays > 0 && (b.KeepDays == 0 || in.KeepDays < b.KeepDays) {
					sev = "warning"
				}
				if msg != "" {
					msg += ". "
				}
				msg += "Aufräumen alter Versionen von " + b.Name + ": " + strconv.Itoa(b.KeepDays) + " auf " + strconv.Itoa(in.KeepDays) + " Tage"
				if err := s3.SetKeepDays(b, in.KeepDays); err != nil {
					return err
				}
			}
			b.Quota, b.Honeypot, b.Tenant = in.Quota, in.Honeypot, in.Tenant
			return nil
		})
		if err != nil {
			return nil, mapS3(err)
		}
		if msg == "" {
			msg = "Bucket " + name(c) + " geändert"
		}
		log(c, sev, "bucket.update", msg)
		return none{}, nil
	})
	on("DELETE /api/v1/buckets/{name}", storage, func(c call) (any, error) {
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		err = mapS3(s.DeleteBucket(name(c), c.actor()))
		if guard.IsCode(err, guard.CodeLocked) {
			log(c, "warning", "bucket.delete.denied", "Löschen des Buckets "+name(c)+" abgelehnt: Bucket enthält Objekte")
		}
		return none{}, err
	})
	on("GET /api/v1/buckets/{name}/objects", any3, func(c call) (any, error) {
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		if _, err := s.Bucket(name(c)); err != nil {
			return nil, mapS3(err)
		}
		q := c.r.URL.Query()
		es, more, err := s.List(name(c), s3.ListQuery{Prefix: q.Get("prefix"), Delimiter: "/", After: q.Get("after"), Max: 200, Versions: q.Get("versions") == "1"})
		if err != nil {
			return nil, err
		}
		type obj struct {
			Prefix    string          `json:"prefix,omitempty"`
			Key       string          `json:"key,omitempty"`
			Version   string          `json:"version,omitempty"`
			Size      int64           `json:"size"`
			Time      time.Time       `json:"time,omitzero"`
			Latest    bool            `json:"latest"`
			Deleted   bool            `json:"deleted,omitempty"`
			Retention guard.Retention `json:"retention"`
		}
		out := []obj{}
		next := ""
		for _, e := range es {
			if e.Version == nil {
				out = append(out, obj{Prefix: e.Prefix})
				next = e.Prefix
				continue
			}
			v := e.Version
			out = append(out, obj{Key: v.Key, Version: v.VersionID(), Size: v.Size, Time: v.Time, Latest: e.IsLatest, Deleted: v.DeleteMarker, Retention: v.Retention})
			next = v.Key
		}
		if !more {
			next = ""
		}
		return map[string]any{"entries": out, "next": next}, nil
	})
	on("DELETE /api/v1/buckets/{name}/objects", storage, func(c call) (any, error) {
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		b, err := s.Bucket(name(c))
		if err != nil {
			return nil, mapS3(err)
		}
		q := c.r.URL.Query()
		if q.Get("key") == "" || q.Get("version") == "" {
			return nil, invalid("key und version werden benötigt")
		}
		if _, err := s.Delete(b, q.Get("key"), q.Get("version"), c.actor()); err != nil {
			if err == s3.ErrNoVersion || err == s3.ErrNoKey {
				err = &guard.Error{Code: guard.CodeNotFound, Msg: "Objekt nicht gefunden"}
			}
			return nil, err
		}
		log(c, "warning", "object.delete", "Objektversion "+b.Name+"/"+q.Get("key")+" gelöscht")
		return none{}, nil
	})

	// --- access keys ---
	on("GET /api/v1/keys", admins, func(c call) (any, error) {
		out := []s3.Key{}
		a.state.view(func(s *State) {
			for _, k := range s.Keys {
				x := *k
				x.Secret = ""
				out = append(out, x)
			}
		})
		return out, nil
	})
	on("POST /api/v1/keys", storage, func(c call) (any, error) {
		in, err := decode[keyReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if err := in.validate(); err != nil {
			return nil, err
		}
		k := &s3.Key{Access: "IM" + strings.ToUpper(randomHex(9)), Secret: randomHex(20), Name: in.Name, Tenant: in.Tenant, Buckets: in.Buckets,
			Perm: in.Perm, AllowCreate: in.AllowCreate, NoPurge: in.NoPurge, Honeypot: in.Honeypot, Created: time.Now().UTC()}
		if in.ExpiresDays > 0 {
			k.Expires = time.Now().UTC().AddDate(0, 0, in.ExpiresDays)
		}
		if err := a.state.update(func(s *State) error { s.Keys = append(s.Keys, k); return nil }); err != nil {
			return nil, err
		}
		log(c, "info", "key.create", "S3-Schlüssel "+k.Name+" ("+k.Access+") angelegt")
		return k, nil
	})
	on("PATCH /api/v1/keys/{name}", storage, func(c call) (any, error) {
		in, err := decode[keyReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if err := in.validate(); err != nil {
			return nil, err
		}
		err = a.state.update(func(s *State) error {
			for _, k := range s.Keys {
				if k.Access == name(c) {
					k.Name, k.Tenant, k.Buckets, k.Perm, k.AllowCreate, k.NoPurge, k.Disabled = in.Name, in.Tenant, in.Buckets, in.Perm, in.AllowCreate, in.NoPurge, in.Disabled
					return nil
				}
			}
			return &guard.Error{Code: guard.CodeNotFound, Msg: "Schlüssel nicht gefunden"}
		})
		if err == nil {
			log(c, "info", "key.update", "S3-Schlüssel "+name(c)+" geändert")
		}
		return none{}, err
	})
	on("DELETE /api/v1/keys/{name}", storage, func(c call) (any, error) {
		err := a.state.update(func(s *State) error {
			n := len(s.Keys)
			s.Keys = slices.DeleteFunc(s.Keys, func(k *s3.Key) bool { return k.Access == name(c) })
			if len(s.Keys) == n {
				return &guard.Error{Code: guard.CodeNotFound, Msg: "Schlüssel nicht gefunden"}
			}
			return nil
		})
		if err == nil {
			log(c, "warning", "key.delete", "S3-Schlüssel "+name(c)+" gelöscht")
		}
		return none{}, err
	})

	// connect creates a bucket and a key that fit one backup program.
	on("POST /api/v1/connections", storage, func(c call) (any, error) {
		in, err := decode[connReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		s, err := a.s3store()
		if err != nil {
			return nil, err
		}
		if !guard.ValidName(in.Name) {
			return nil, invalid("Name: 3 bis 63 Zeichen, Kleinbuchstaben, Ziffern, Punkt und Bindestrich")
		}
		if in.Quota < 0 || in.Days < 0 {
			return nil, invalid("Ungültiger Wert")
		}
		b := s3.Bucket{Name: in.Name, ObjectLock: true, Quota: in.Quota}
		if in.Days > 0 {
			if err := s3.SetDefaultRetention(&b, guard.ModeCompliance, in.Days, false); err != nil {
				return nil, mapS3(err)
			}
		}
		if err := s3.SetKeepDays(&b, in.KeepDays); err != nil {
			return nil, mapS3(err)
		}
		if err := s.CreateBucket(b, c.actor()); err != nil {
			return nil, mapS3(err)
		}
		k := &s3.Key{Access: "IM" + strings.ToUpper(randomHex(9)), Secret: randomHex(20), Name: in.Name, Buckets: []string{in.Name}, Perm: "readwrite", NoPurge: in.NoPurge, Created: time.Now().UTC()}
		if err := a.state.update(func(s *State) error { s.Keys = append(s.Keys, k); return nil }); err != nil {
			s.DeleteBucket(in.Name, c.actor())
			return nil, err
		}
		log(c, "info", "connection.create", "Bucket "+in.Name+" mit S3-Schlüssel "+k.Access+" für ein Backup-Programm eingerichtet")
		return map[string]string{"bucket": in.Name, "access": k.Access, "secret": k.Secret}, nil
	})

	// --- shares ---
	on("GET /api/v1/shares", any3, func(c call) (any, error) {
		out := []guard.Share{}
		return &out, a.guard.Call("ShareList", nil, &out)
	})
	share := func(method string) func(call) (any, error) {
		return func(c call) (any, error) {
			in, err := decode[guard.ShareReq](c.w, c.r)
			if err != nil {
				return nil, err
			}
			in.Actor = c.actor()
			if n := name(c); n != "" {
				in.Share.Name = n
			}
			gen := ""
			if method == "ShareCreate" && in.Password == "" {
				gen = guard.Password()
				in.Password = gen
			}
			if err := a.guard.Call(method, in, nil); err != nil {
				return nil, err
			}
			return map[string]string{"user": "smb-" + in.Share.Name, "password": gen}, nil
		}
	}
	on("POST /api/v1/shares", storage, share("ShareCreate"))
	on("PATCH /api/v1/shares/{name}", storage, share("ShareUpdate"))
	on("DELETE /api/v1/shares/{name}", storage, func(c call) (any, error) {
		return none{}, a.guard.Call("ShareDelete", guard.NameReq{Name: name(c), Actor: c.actor()}, nil)
	})
	on("GET /api/v1/shares/{name}/snapshots", any3, func(c call) (any, error) {
		out := []guard.Snapshot{}
		return &out, a.guard.Call("SnapshotList", guard.NameReq{Name: name(c)}, &out)
	})
	on("POST /api/v1/shares/{name}/snapshots", storage, func(c call) (any, error) {
		var out guard.Snapshot
		return &out, a.guard.Call("SnapshotCreate", guard.SnapReq{Share: name(c), Actor: c.actor()}, &out)
	})
	on("PATCH /api/v1/shares/{name}/snapshots/{snap}", storage, func(c call) (any, error) {
		in, err := decode[struct {
			Until time.Time `json:"until"`
		}](c.w, c.r)
		if err != nil {
			return nil, err
		}
		return none{}, a.guard.Call("SnapshotExtend", guard.SnapReq{Share: name(c), Name: c.r.PathValue("snap"), Until: in.Until, Actor: c.actor()}, nil)
	})
	on("DELETE /api/v1/shares/{name}/snapshots/{snap}", storage, func(c call) (any, error) {
		return none{}, a.guard.Call("SnapshotDelete", guard.SnapReq{Share: name(c), Name: c.r.PathValue("snap"), Actor: c.actor()}, nil)
	})
	on("GET /api/v1/recoveries", any3, func(c call) (any, error) {
		out := []guard.Recovery{}
		return &out, a.guard.Call("RecoveryList", nil, &out)
	})
	on("POST /api/v1/recoveries", storage, func(c call) (any, error) {
		in, err := decode[guard.RecoveryReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		in.Actor = c.actor()
		var out guard.RecoveryResp
		return &out, a.guard.Call("RecoveryCreate", in, &out)
	})
	on("DELETE /api/v1/recoveries/{name}", storage, func(c call) (any, error) {
		return none{}, a.guard.Call("RecoveryDelete", guard.NameReq{Name: name(c), Actor: c.actor()}, nil)
	})

	// --- users and tokens ---
	on("GET /api/v1/users", audit, func(c call) (any, error) {
		out := []User{}
		a.state.view(func(s *State) {
			for _, u := range s.Users {
				x := *u
				x.Hash, x.TOTP, x.LastStep = "", "", 0
				out = append(out, x)
			}
		})
		return out, nil
	})
	on("POST /api/v1/users", security, func(c call) (any, error) {
		in, err := decode[userReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if !userRe.MatchString(in.Name) {
			return nil, invalid("Benutzername: 3 bis 32 Zeichen, Kleinbuchstaben, Ziffern, Punkt, Bindestrich")
		}
		if err := validRoles(in.Roles); err != nil {
			return nil, err
		}
		pw := guard.Password()
		h := hashPassword(pw)
		if err := a.state.update(func(s *State) error {
			if s.user(in.Name) != nil {
				return &guard.Error{Code: guard.CodeExists, Msg: "Der Benutzer existiert bereits"}
			}
			s.Users = append(s.Users, &User{Name: in.Name, Hash: h, Roles: in.Roles, MustEnroll: true, Created: time.Now().UTC()})
			return nil
		}); err != nil {
			return nil, err
		}
		log(c, "warning", "user.create", "Benutzer "+in.Name+" angelegt ("+strings.Join(in.Roles, ", ")+")")
		return map[string]string{"password": pw}, nil
	})
	on("PATCH /api/v1/users/{name}", security, func(c call) (any, error) {
		in, err := decode[userReq](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if err := validRoles(in.Roles); err != nil {
			return nil, err
		}
		if err := a.state.update(func(s *State) error {
			u := s.user(name(c))
			if u == nil {
				return &guard.Error{Code: guard.CodeNotFound, Msg: "Benutzer nicht gefunden"}
			}
			u.Roles, u.Disabled = in.Roles, in.Disabled
			return securityLeft(s)
		}); err != nil {
			return nil, err
		}
		log(c, "warning", "user.update", "Benutzer "+name(c)+" geändert ("+strings.Join(in.Roles, ", ")+")")
		return none{}, nil
	})
	on("POST /api/v1/users/{name}/reset", security, func(c call) (any, error) {
		pw := guard.Password()
		h := hashPassword(pw)
		if err := a.state.update(func(s *State) error {
			u := s.user(name(c))
			if u == nil {
				return &guard.Error{Code: guard.CodeNotFound, Msg: "Benutzer nicht gefunden"}
			}
			u.Hash, u.TOTP, u.LastStep, u.MustEnroll = h, "", 0, true
			return securityLeft(s)
		}); err != nil {
			return nil, err
		}
		a.dropSessions(name(c))
		log(c, "warning", "user.reset", "Zugangsdaten von "+name(c)+" zurückgesetzt")
		return map[string]string{"password": pw}, nil
	})
	on("DELETE /api/v1/users/{name}", security, func(c call) (any, error) {
		if err := a.state.update(func(s *State) error {
			n := len(s.Users)
			s.Users = slices.DeleteFunc(s.Users, func(u *User) bool { return u.Name == name(c) })
			if len(s.Users) == n {
				return &guard.Error{Code: guard.CodeNotFound, Msg: "Benutzer nicht gefunden"}
			}
			return securityLeft(s)
		}); err != nil {
			return nil, err
		}
		a.dropSessions(name(c))
		log(c, "warning", "user.delete", "Benutzer "+name(c)+" gelöscht")
		return none{}, nil
	})
	on("GET /api/v1/tokens", any3, func(c call) (any, error) {
		out := []Token{}
		a.state.view(func(s *State) {
			for _, t := range s.Tokens {
				if t.Owner == c.id.Name || c.id.has(RoleSecurity) {
					x := *t
					x.Hash = ""
					out = append(out, x)
				}
			}
		})
		return out, nil
	})
	on("POST /api/v1/tokens", any3, func(c call) (any, error) {
		in, err := decode[struct {
			Name  string   `json:"name"`
			Roles []string `json:"roles"`
			Days  int      `json:"days"`
		}](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if c.id.Token {
			return nil, invalid("Token können nur in einer Browser-Sitzung mit MFA angelegt werden")
		}
		if in.Name == "" || len(in.Name) > 64 || in.Days < 1 || in.Days > 365 {
			return nil, invalid("Name und Gültigkeit von 1 bis 365 Tagen werden benötigt")
		}
		if err := validRoles(in.Roles); err != nil {
			return nil, err
		}
		for _, r := range in.Roles {
			if !c.id.has(r) {
				return nil, invalid("Ein Token kann nicht mehr Rechte haben als dein Konto")
			}
		}
		secret := "imt_" + randomHex(24)
		t := &Token{ID: randomHex(6), Name: in.Name, Hash: hashToken(secret), Roles: in.Roles, Owner: c.id.Name, Created: time.Now().UTC(), Expires: time.Now().UTC().AddDate(0, 0, in.Days)}
		if err := a.state.update(func(s *State) error { s.Tokens = append(s.Tokens, t); return nil }); err != nil {
			return nil, err
		}
		log(c, "warning", "token.create", "API-Token "+in.Name+" angelegt")
		return map[string]string{"token": secret, "id": t.ID}, nil
	})
	on("DELETE /api/v1/tokens/{name}", any3, func(c call) (any, error) {
		err := a.state.update(func(s *State) error {
			n := len(s.Tokens)
			s.Tokens = slices.DeleteFunc(s.Tokens, func(t *Token) bool {
				return t.ID == name(c) && (t.Owner == c.id.Name || c.id.has(RoleSecurity))
			})
			if len(s.Tokens) == n {
				return &guard.Error{Code: guard.CodeNotFound, Msg: "Token nicht gefunden"}
			}
			return nil
		})
		if err == nil {
			log(c, "info", "token.delete", "API-Token widerrufen")
		}
		return none{}, err
	})

	// --- audit ---
	on("GET /api/v1/audit", any3, func(c call) (any, error) {
		q := c.r.URL.Query()
		before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		out := []guard.Event{}
		return &out, a.guard.Call("AuditRead", guard.AuditQuery{Limit: limit, Before: before, Severity: q.Get("severity"), Text: q.Get("text")}, &out)
	})
	on("GET /api/v1/audit/verify", audit, func(c call) (any, error) {
		var out guard.AuditVerifyResp
		return &out, a.guard.Call("AuditVerify", nil, &out)
	})
	on("GET /api/v1/audit/access", audit, func(c call) (any, error) {
		out := []string{}
		return &out, a.guard.Call("AccessTail", guard.AuditQuery{Limit: 500, Text: c.r.URL.Query().Get("text")}, &out)
	})

	// --- alert settings ---
	on("GET /api/v1/alerts/config", audit, func(c call) (any, error) {
		var x AlertConfig
		a.state.view(func(s *State) { x = s.Alerts })
		x.Mail.Pass, x.Webhook.Secret = "", ""
		return x, nil
	})
	on("PUT /api/v1/alerts/config", security, func(c call) (any, error) {
		in, err := decode[AlertConfig](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if err := validateAlerts(&in); err != nil {
			return nil, err
		}
		if err := a.state.update(func(s *State) error {
			// Stored secrets are never sent to the browser. Keep them only while
			// the target stays the same, or they could be sent elsewhere.
			if in.Mail.Pass == "" && in.Mail.Host == s.Alerts.Mail.Host {
				in.Mail.Pass = s.Alerts.Mail.Pass
			}
			if in.Webhook.Secret == "" && in.Webhook.URL == s.Alerts.Webhook.URL {
				in.Webhook.Secret = s.Alerts.Webhook.Secret
			}
			s.Alerts = in
			return nil
		}); err != nil {
			return nil, err
		}
		log(c, "warning", "alerts.config", "Alarmierung geändert")
		return none{}, nil
	})
	on("POST /api/v1/alerts/test", security, func(c call) (any, error) {
		var x AlertConfig
		a.state.view(func(s *State) { x = s.Alerts })
		e := guard.Event{Time: time.Now().UTC(), Severity: "critical", Kind: "test", Actor: c.actor(), Msg: "Testmeldung von Immuti"}
		res := map[string]string{}
		put := func(k string, err error) {
			res[k] = "ok"
			if err != nil {
				res[k] = err.Error()
			}
		}
		if x.Syslog.Addr != "" {
			put("syslog", sendSyslog(x, []guard.Event{e}))
		}
		if x.Webhook.URL != "" {
			put("webhook", sendWebhook(x, e))
		}
		if x.Mail.Host != "" {
			put("mail", sendMail(x, []guard.Event{e}))
		}
		return res, nil
	})

	// --- system ---
	on("GET /api/v1/network", any3, func(c call) (any, error) {
		var out guard.NetStatus
		return &out, a.guard.Call("NetGet", nil, &out)
	})
	on("PUT /api/v1/network", storage, func(c call) (any, error) {
		in, err := decode[guard.NetConfig](c.w, c.r)
		if err != nil {
			return nil, err
		}
		return none{}, a.guard.Call("NetSet", map[string]any{"config": in, "actor": c.actor()}, nil)
	})
	on("POST /api/v1/update", security, func(c call) (any, error) {
		v, err := a.guard.Update(c.actor(), c.r.Body)
		a.refresh()
		return map[string]string{"version": v}, err
	})
	on("POST /api/v1/power/{name}", admins, func(c call) (any, error) {
		return none{}, a.guard.Call("Power", guard.NameReq{Name: name(c), Actor: c.actor()}, nil)
	})
	on("GET /api/v1/tls", any3, func(c call) (any, error) {
		x, err := x509.ParseCertificate(a.cert.Load().Certificate[0])
		if err != nil {
			return nil, err
		}
		ips := append([]net.IP{}, x.IPAddresses...)
		fp, fp1 := sha256.Sum256(x.Raw), sha1.Sum(x.Raw) // Windows shows SHA-1
		chain := []byte{}
		for _, d := range a.cert.Load().Certificate {
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
		}
		return map[string]any{"subject": x.Subject.CommonName, "names": x.DNSNames, "ips": ips, "pem": string(chain), "not_after": x.NotAfter, "sha256": hex.EncodeToString(fp[:]), "sha1": hex.EncodeToString(fp1[:]), "self_signed": x.Issuer.String() == x.Subject.String()}, nil
	})
	on("PUT /api/v1/tls", security, func(c call) (any, error) {
		in, err := decode[struct {
			Cert string `json:"cert"`
			Key  string `json:"key"`
		}](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if _, err := tls.X509KeyPair([]byte(in.Cert), []byte(in.Key)); err != nil {
			return nil, invalid("Zertifikat und Schlüssel passen nicht zusammen oder sind kein PEM: " + err.Error())
		}
		if err := a.saveCert([]byte(in.Cert), []byte(in.Key)); err != nil {
			return nil, err
		}
		log(c, "warning", "tls.update", "TLS-Zertifikat ersetzt")
		return none{}, nil
	})
	on("POST /api/v1/tls/renew", security, func(c call) (any, error) {
		in, err := decode[struct {
			Names []string `json:"names"`
		}](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if len(in.Names) > 20 {
			return nil, invalid("Höchstens 20 Namen")
		}
		for _, n := range in.Names {
			if net.ParseIP(n) == nil && (len(n) > 253 || !dnsRe.MatchString(n)) {
				return nil, invalid("Ungültiger Name " + n)
			}
		}
		if err := a.renewCert(in.Names); err != nil {
			return nil, err
		}
		log(c, "warning", "tls.update", "Selbst signiertes TLS-Zertifikat neu ausgestellt")
		return none{}, nil
	})
	on("GET /api/v1/s3/settings", any3, func(c call) (any, error) { return s3Settings{a.s3TLS12()}, nil })
	on("PUT /api/v1/s3/settings", security, func(c call) (any, error) {
		in, err := decode[s3Settings](c.w, c.r)
		if err != nil {
			return nil, err
		}
		if !in.TLS12 && a.cfg.S3TLS12 {
			return nil, invalid("TLS 1.2 ist in diesem Image fest eingeschaltet")
		}
		if err := a.state.update(func(s *State) error { s.S3TLS12 = in.TLS12; return nil }); err != nil {
			return nil, err
		}
		log(c, "warning", "s3.tls", map[bool]string{true: "TLS 1.2 für S3 zugelassen", false: "S3 nimmt nur noch TLS 1.3 an"}[in.TLS12])
		return none{}, nil
	})
}

// adoptKeys takes S3 keys and alert settings from an imported pool. Accounts
// are not taken over: whoever sets up the new system stays the administrator.
func (a *App) adoptKeys() error {
	old, err := openState(a.state.mirror, a.state.mirror)
	if err != nil {
		return err
	}
	return a.state.update(func(s *State) error {
		if len(s.Keys) == 0 {
			s.Keys, s.Alerts, s.S3TLS12 = old.st.Keys, old.st.Alerts, old.st.S3TLS12
		}
		return nil
	})
}
