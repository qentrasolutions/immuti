// Package app is the unprivileged service: web console, REST API and S3.
package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"immuti/internal/s3"
)

const (
	RoleStorage  = "storage"  // pool, buckets, keys, shares
	RoleSecurity = "security" // users, alerts, certificates, updates
	RoleAuditor  = "auditor"  // read only, plus access log
)

type User struct {
	Name       string    `json:"name"`
	Hash       string    `json:"hash"`
	Roles      []string  `json:"roles"`
	TOTP       string    `json:"totp,omitempty"`
	LastStep   int64     `json:"last_step,omitempty"` // prevents code reuse
	MustEnroll bool      `json:"must_enroll,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	Created    time.Time `json:"created"`
	LastLogin  time.Time `json:"last_login,omitzero"`
}

type Token struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Hash    string    `json:"hash,omitempty"`
	Roles   []string  `json:"roles"`
	Owner   string    `json:"owner"`
	Expires time.Time `json:"expires"`
	Created time.Time `json:"created"`
}

type AlertConfig struct {
	CapacityWarn int `json:"capacity_warn"` // percent
	CapacityCrit int `json:"capacity_crit"`
	Syslog       struct {
		Addr  string `json:"addr"`  // host:port
		Proto string `json:"proto"` // udp, tcp, tls
	} `json:"syslog"`
	Webhook struct {
		URL    string `json:"url"`
		Secret string `json:"secret,omitempty"`
	} `json:"webhook"`
	Mail struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		TLS  string `json:"tls"` // starttls, tls
		User string `json:"user"`
		Pass string `json:"pass,omitempty"`
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"mail"`
	MinSeverity string `json:"min_severity"` // for webhook and mail
}

type State struct {
	Users    []*User     `json:"users"`
	Keys     []*s3.Key   `json:"keys"`
	Tokens   []*Token    `json:"tokens"`
	Alerts   AlertConfig `json:"alerts"`
	S3TLS12  bool        `json:"s3_tls12,omitempty"` // also accept TLS 1.2 on the S3 port
	LastSent int64       `json:"last_sent"`          // audit sequence already forwarded
}

type stateStore struct {
	mu     sync.RWMutex
	file   string
	mirror string // second copy on the pool
	st     State
	keys   map[string]*s3.Key
}

func openState(file, mirror string) (*stateStore, error) {
	s := &stateStore{file: file, mirror: mirror, st: State{Alerts: AlertConfig{CapacityWarn: 80, CapacityCrit: 90, MinSeverity: "critical"}}}
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &s.st)
	} else if os.IsNotExist(err) {
		err = nil
	}
	s.reindex()
	return s, err
}

func (s *stateStore) reindex() {
	s.keys = map[string]*s3.Key{}
	for _, k := range s.st.Keys {
		s.keys[k.Access] = k
	}
}

func (s *stateStore) view(fn func(*State)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(&s.st)
}

// update applies fn to a copy, so a failed change leaves no trace.
func (s *stateStore) update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.st)
	var n State
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	if err := fn(&n); err != nil {
		return err
	}
	out, _ := json.MarshalIndent(n, "", " ")
	if err := writeSync(s.file, out); err != nil {
		return err
	}
	writeSync(s.mirror, out) // best effort; no pool before setup
	s.st = n
	s.reindex()
	return nil
}

func writeSync(p string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func (s *stateStore) findKey(access string) *s3.Key {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keys[access]
}

func (st *State) user(n string) *User {
	for _, u := range st.Users {
		if u.Name == n {
			return u
		}
	}
	return nil
}

// --- credentials ---

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var argonSlots = make(chan struct{}, 2) // bounds memory during login floods

const (
	argonMem  = 64 << 10
	argonTime = 3
	argonPar  = 2
)

func hashPassword(pw string) string {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	salt := make([]byte, 16)
	rand.Read(salt)
	k := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonPar, 32)
	return base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(k)
}

func checkHash(pw, h string) bool {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	a, b, _ := strings.Cut(h, "$")
	salt, _ := base64.RawStdEncoding.DecodeString(a)
	want, _ := base64.RawStdEncoding.DecodeString(b)
	got := argon2.IDKey([]byte(pw), salt, argonTime, argonMem, argonPar, 32)
	return len(want) == 32 && subtle.ConstantTimeCompare(got, want) == 1
}

func hashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }

func newTOTP() string {
	b := make([]byte, 20)
	rand.Read(b)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func totpCode(secret string, step int64) string {
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return ""
	}
	h := hmac.New(sha1.New, k)
	binary.Write(h, binary.BigEndian, step)
	s := h.Sum(nil)
	o := s[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1000000)
}

// checkTOTP accepts one step of clock drift and returns the matched step.
func checkTOTP(secret, code string, last int64, now time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 || secret == "" {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, s := range []int64{cur, cur - 1, cur + 1} {
		if s > last && subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}
