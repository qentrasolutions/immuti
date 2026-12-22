package guard

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type shareState struct {
	NextUID    int        `json:"next_uid"`
	Shares     []Share    `json:"shares"`
	Recoveries []Recovery `json:"recoveries"`
}

// Shares owns SMB shares, their snapshots and recovery shares. The snapshot
// logic runs here, not in the web process, so that taking over the web process
// is not enough to stop snapshots.
type Shares struct {
	mu    sync.Mutex
	file  string
	st    shareState
	store Storage
	smb   *samba
	clock *Clock
	audit *Audit
	mount string
	live  map[string]*liveShare

	forceAfter time.Duration
}

type liveShare struct {
	token      string
	lastChange time.Time // monotonic
	firstDirty time.Time // monotonic; zero while clean
	lastDaily  string
	open       int
	dirty      bool
}

const (
	firstShareUID = 200000
	maxSnapDays   = 3650
)

var timeRe = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)

func newShares(file string, store Storage, smb *samba, clock *Clock, audit *Audit, mount string) (*Shares, error) {
	s := &Shares{file: file, store: store, smb: smb, clock: clock, audit: audit, mount: mount,
		live: map[string]*liveShare{}, forceAfter: 24 * time.Hour, st: shareState{NextUID: firstShareUID}}
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &s.st)
	} else if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return s, s.smb.write(s.st.Shares, s.st.Recoveries)
}

func (s *Shares) save() error {
	b, _ := json.MarshalIndent(s.st, "", " ")
	if err := atomicWrite(s.file, b, 0o600); err != nil {
		return err
	}
	// A second copy on the pool lets a replaced system disk recover the shares.
	atomicWrite(filepath.Join(s.mount, kindSystem, "shares.json"), b, 0o600)
	return s.smb.write(s.st.Shares, s.st.Recoveries)
}

// adopt loads the share list from an imported pool.
func (s *Shares) adopt() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.st.Shares) > 0 {
		return nil // this system was only unlocked, its own state is complete
	}
	b, err := os.ReadFile(filepath.Join(s.mount, kindSystem, "shares.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var st shareState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	for i := range st.Shares {
		st.Shares[i].Disabled = true // passwords are not on the pool; set a new one to enable
	}
	st.Recoveries = nil
	s.st = st
	return s.save()
}

func (s *Shares) find(name string) *Share {
	for i := range s.st.Shares {
		if s.st.Shares[i].Name == name {
			return &s.st.Shares[i]
		}
	}
	return nil
}

func validateShare(sh *Share) error {
	if !ValidName(sh.Name) || len(sh.Name) > 32 || strings.Contains(sh.Name, ".") {
		return errf(CodeInvalid, "Freigabename: 3 bis 32 Zeichen, nur Kleinbuchstaben, Ziffern und Bindestrich")
	}
	for _, r := range []string{"global", "homes", "printers", "ipc", "print"} {
		if sh.Name == r {
			return errf(CodeInvalid, "Der Name %s ist reserviert", r)
		}
	}
	if _, ok := profiles[sh.Profile]; !ok {
		return errf(CodeInvalid, "unbekanntes Profil")
	}
	if sh.RetentionDays < 1 || sh.RetentionDays > maxSnapDays {
		return errf(CodeInvalid, "Aufbewahrung muss zwischen 1 und %d Tagen liegen", maxSnapDays)
	}
	if sh.IdleMinutes < 1 || sh.IdleMinutes > 720 {
		return errf(CodeInvalid, "Ruhezeit muss zwischen 1 und 720 Minuten liegen")
	}
	if sh.DailyAt != "" && !timeRe.MatchString(sh.DailyAt) {
		return errf(CodeInvalid, "Uhrzeit bitte als HH:MM angeben")
	}
	for _, h := range sh.HostsAllow {
		if _, err := netip.ParsePrefix(h); err != nil {
			if _, err := netip.ParseAddr(h); err != nil {
				return errf(CodeInvalid, "ungültige Quelladresse %q", h)
			}
		}
	}
	return nil
}

func checkPassword(pw string) error {
	if len(pw) < 14 || len(pw) > 127 || strings.ContainsAny(pw, "\r\n") {
		return errf(CodeInvalid, "Das Kennwort braucht 14 bis 127 Zeichen")
	}
	return nil
}

func (s *Shares) nameTaken(n string) bool {
	if s.find(n) != nil {
		return true
	}
	for _, r := range s.st.Recoveries {
		if r.Name == n {
			return true
		}
	}
	return false
}

func (s *Shares) Create(r ShareReq) error {
	sh := r.Share
	if err := validateShare(&sh); err != nil {
		return err
	}
	if err := checkPassword(r.Password); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nameTaken(sh.Name) {
		return errf(CodeExists, "Freigabe %s existiert bereits", sh.Name)
	}
	sh.UID = s.st.NextUID
	sh.User = "smb-" + sh.Name
	sh.Created = s.clock.Now().UTC()
	if err := s.store.CreateDataset(kindSMB, sh.Name, sh.Quota); err != nil {
		return err
	}
	// Clients see only "data", never the dataset root with its .zfs directory.
	data := filepath.Join(s.mount, kindSMB, sh.Name, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		return err
	}
	if err := os.Chown(data, sh.UID, sh.UID); err != nil {
		return err
	}
	s.st.NextUID++
	s.st.Shares = append(s.st.Shares, sh)
	if err := s.save(); err != nil {
		return err
	}
	if err := s.smb.setPassword(sh.User, r.Password); err != nil {
		return err
	}
	s.smb.reload("")
	s.audit.Append(Event{Kind: "share.create", Actor: r.Actor, Msg: "Freigabe " + sh.Name + " angelegt",
		Data: map[string]any{"profile": sh.Profile, "retention_days": sh.RetentionDays}})
	return nil
}

func (s *Shares) Update(r ShareReq) error {
	n := r.Share
	if err := validateShare(&n); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sh := s.find(n.Name)
	if sh == nil {
		return errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	if r.Password != "" {
		if err := checkPassword(r.Password); err != nil {
			return err
		}
		if err := s.smb.setPassword(sh.User, r.Password); err != nil {
			return err
		}
	}
	if n.Quota != sh.Quota {
		if err := s.store.SetQuota(kindSMB, sh.Name, n.Quota); err != nil {
			return err
		}
	}
	sev := "info"
	msg := "Freigabe " + sh.Name + " geändert"
	if n.RetentionDays < sh.RetentionDays {
		sev = "warning"
		msg = fmt.Sprintf("Aufbewahrung für künftige Snapshots von %s verkürzt: %d auf %d Tage", sh.Name, sh.RetentionDays, n.RetentionDays)
	}
	n.User, n.UID, n.Created = sh.User, sh.UID, sh.Created
	*sh = n
	if err := s.save(); err != nil {
		return err
	}
	cut := ""
	if n.Disabled || r.Password != "" {
		cut = n.Name
	}
	s.smb.reload(cut)
	return s.audit.Append(Event{Kind: "share.update", Severity: sev, Actor: r.Actor, Msg: msg, Data: map[string]any{"disabled": n.Disabled}})
}

func (s *Shares) Delete(r NameReq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh := s.find(r.Name)
	if sh == nil {
		return errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	snaps, err := s.store.Snapshots(sh.Name)
	if err != nil {
		return err
	}
	for _, sn := range snaps {
		if sn.Locked {
			s.audit.Append(Event{Kind: "share.delete.denied", Severity: "warning", Actor: r.Actor, Msg: "Löschen der Freigabe " + sh.Name + " abgelehnt: gesperrte Snapshots vorhanden"})
			return errf(CodeLocked, "Snapshot %s ist bis %s gesperrt", sn.Name, sn.RetainUntil.Format(time.RFC3339))
		}
	}
	for _, rec := range s.st.Recoveries {
		if rec.Share == sh.Name {
			return errf(CodeState, "Bitte zuerst die Recovery-Freigabe %s entfernen", rec.Name)
		}
	}
	for _, sn := range snaps {
		if err := s.store.DestroySnapshot(sh.Name, sn.Name); err != nil {
			return err
		}
	}
	name, user := sh.Name, sh.User
	keep := s.st.Shares[:0:0]
	for _, x := range s.st.Shares {
		if x.Name != name {
			keep = append(keep, x)
		}
	}
	s.smb.dropUser(user)
	old := s.st.Shares
	s.st.Shares = keep
	if err := s.save(); err != nil {
		s.st.Shares = old
		return err
	}
	s.smb.reload(name)
	if err := s.store.DestroyDataset(kindSMB, name); err != nil {
		return err
	}
	delete(s.live, name)
	return s.audit.Append(Event{Kind: "share.delete", Severity: "warning", Actor: r.Actor, Msg: "Freigabe " + name + " gelöscht"})
}

func (s *Shares) List() ([]Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Share, len(s.st.Shares))
	copy(out, s.st.Shares)
	for i := range out {
		if u, err := s.store.Usage(kindSMB, out[i].Name); err == nil {
			out[i].Used = u.Used
		}
		if sn, err := s.store.Snapshots(out[i].Name); err == nil {
			out[i].Snapshots = len(sn)
			if len(sn) > 0 {
				out[i].LastSnapshot = sn[len(sn)-1].Created
			}
		}
		if l := s.live[out[i].Name]; l != nil {
			out[i].Pending, out[i].OpenFiles = l.dirty, l.open
		}
	}
	return out, nil
}

func (s *Shares) snapshot(sh *Share, prefix, actor string) (Snapshot, error) {
	now := s.clock.Now().UTC()
	until := s.clock.Ahead().UTC().AddDate(0, 0, sh.RetentionDays)
	name := prefix + "-" + now.Format("20060102T150405Z")
	if err := s.store.Snapshot(sh.Name, name, until); err != nil {
		s.audit.Append(Event{Kind: "snapshot.error", Severity: "critical", Actor: actor, Msg: "Snapshot von " + sh.Name + " fehlgeschlagen: " + err.Error()})
		return Snapshot{}, err
	}
	s.audit.Append(Event{Kind: "snapshot.create", Actor: actor, Msg: "Snapshot " + sh.Name + "@" + name + " erstellt",
		Data: map[string]any{"retain_until": until}})
	return Snapshot{Share: sh.Name, Name: name, Created: now, RetainUntil: until, Locked: true}, nil
}

func (s *Shares) SnapshotNow(r SnapReq) (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh := s.find(r.Share)
	if sh == nil {
		return Snapshot{}, errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	return s.snapshot(sh, "manual", r.Actor)
}

func (s *Shares) snap(share, name string) (Snapshot, error) {
	snaps, err := s.store.Snapshots(share)
	if err != nil {
		return Snapshot{}, err
	}
	for _, x := range snaps {
		if x.Name == name {
			return x, nil
		}
	}
	return Snapshot{}, errf(CodeNotFound, "Snapshot nicht gefunden")
}

func (s *Shares) ExtendSnapshot(r SnapReq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.find(r.Share) == nil {
		return errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	cur, err := s.snap(r.Share, r.Name)
	if err != nil {
		return err
	}
	if !r.Until.After(cur.RetainUntil) {
		s.audit.Append(Event{Kind: "snapshot.shorten.denied", Severity: "warning", Actor: r.Actor, Msg: "Verkürzen der Sperrfrist von " + r.Share + "@" + r.Name + " abgelehnt"})
		return errf(CodeLocked, "Die Sperrfrist kann nur verlängert werden")
	}
	if r.Until.After(s.clock.Ahead().AddDate(0, 0, maxSnapDays+1)) {
		return errf(CodeInvalid, "Sperrfrist zu lang")
	}
	if err := s.store.SetRetainUntil(r.Share, r.Name, r.Until); err != nil {
		return err
	}
	return s.audit.Append(Event{Kind: "snapshot.extend", Actor: r.Actor, Msg: "Sperrfrist von " + r.Share + "@" + r.Name + " verlängert bis " + r.Until.UTC().Format(time.RFC3339)})
}

func (s *Shares) DeleteSnapshot(r SnapReq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.find(r.Share) == nil {
		return errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	cur, err := s.snap(r.Share, r.Name)
	if err != nil {
		return err
	}
	if cur.Locked {
		s.audit.Append(Event{Kind: "snapshot.delete.denied", Severity: "warning", Actor: r.Actor, Msg: "Löschen des gesperrten Snapshots " + r.Share + "@" + r.Name + " abgelehnt"})
		return errf(CodeLocked, "Snapshot ist bis %s gesperrt", cur.RetainUntil.Format(time.RFC3339))
	}
	if err := s.store.DestroySnapshot(r.Share, r.Name); err != nil {
		return err
	}
	return s.audit.Append(Event{Kind: "snapshot.delete", Actor: r.Actor, Msg: "Abgelaufener Snapshot " + r.Share + "@" + r.Name + " gelöscht"})
}

// Password returns a random password of 24 characters.
func Password() string {
	b := make([]byte, 15)
	rand.Read(b)
	return strings.ToLower(base32.StdEncoding.EncodeToString(b))
}

func (s *Shares) CreateRecovery(r RecoveryReq) (RecoveryResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res RecoveryResp
	sh := s.find(r.Share)
	if sh == nil {
		return res, errf(CodeNotFound, "Freigabe nicht gefunden")
	}
	if _, err := s.snap(r.Share, r.Snapshot); err != nil {
		return res, err
	}
	name := ""
	for i := 1; name == "" || s.nameTaken(name); i++ {
		name = fmt.Sprintf("restore-%s-%d", sh.Name, i)
	}
	if err := s.store.Clone(r.Share, r.Snapshot, name, r.Writable); err != nil {
		return res, err
	}
	rec := Recovery{Name: name, Share: r.Share, Snapshot: r.Snapshot, UID: s.st.NextUID, Writable: r.Writable, Created: s.clock.Now().UTC()}
	rec.User = fmt.Sprintf("restore-%d", rec.UID-firstShareUID)
	rec.FileUser = sh.User
	s.st.NextUID++
	s.st.Recoveries = append(s.st.Recoveries, rec)
	if err := s.save(); err != nil {
		return res, err
	}
	pw := Password()
	if err := s.smb.setPassword(rec.User, pw); err != nil {
		return res, err
	}
	s.smb.reload("")
	s.audit.Append(Event{Kind: "recovery.create", Severity: "warning", Actor: r.Actor, Msg: "Recovery-Freigabe " + name + " aus " + r.Share + "@" + r.Snapshot + " bereitgestellt",
		Data: map[string]any{"writable": r.Writable}})
	return RecoveryResp{rec, pw}, nil
}

func (s *Shares) DeleteRecovery(r NameReq) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rec := range s.st.Recoveries {
		if rec.Name != r.Name {
			continue
		}
		s.smb.dropUser(rec.User)
		s.st.Recoveries = append(s.st.Recoveries[:i:i], s.st.Recoveries[i+1:]...)
		if err := s.save(); err != nil {
			return err
		}
		s.smb.reload(rec.Name)
		var err error
		for try := 0; try < 10; try++ { // smbd needs a moment to leave the directory
			if err = s.store.DestroyClone(rec.Name); err == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil {
			s.st.Recoveries = append(s.st.Recoveries, rec)
			s.save()
			return err
		}
		return s.audit.Append(Event{Kind: "recovery.delete", Actor: r.Actor, Msg: "Recovery-Freigabe " + rec.Name + " entfernt"})
	}
	return errf(CodeNotFound, "Recovery-Freigabe nicht gefunden")
}

func (s *Shares) Recoveries() []Recovery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Recovery{}, s.st.Recoveries...)
}

func (s *Shares) isHoneypot(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh := s.find(name)
	return sh != nil && sh.Honeypot
}

// Run watches all shares and takes snapshots when a backup run has finished.
func (s *Shares) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var lastExpire time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.check()
		if time.Since(lastExpire) > 10*time.Minute {
			lastExpire = time.Now()
			s.expire()
		}
	}
}

func (s *Shares) check() {
	writers, werr := s.smb.openWriters()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.st.Shares {
		sh := &s.st.Shares[i]
		token, dirty, err := s.store.Dirty(sh.Name)
		if err != nil {
			continue
		}
		l := s.live[sh.Name]
		if l == nil {
			l = &liveShare{token: token, lastChange: time.Now(), lastDaily: s.clock.Now().UTC().Format("2006-01-02")}
			if sh.DailyAt == "" || s.clock.Now().UTC().Format("15:04") < sh.DailyAt {
				l.lastDaily = ""
			}
			s.live[sh.Name] = l
		}
		if token != l.token {
			l.token, l.lastChange = token, time.Now()
		}
		if dirty && s.untouched(sh.Name) {
			dirty = false // a new, empty share must stay deletable
		}
		l.dirty = dirty
		l.open = writers[filepath.Join(s.mount, kindSMB, sh.Name, "data")]
		if !dirty {
			l.firstDirty = time.Time{}
			continue
		}
		if l.firstDirty.IsZero() {
			l.firstDirty = time.Now()
		}
		if reason := s.due(sh, l, werr == nil); reason != "" {
			if _, err := s.snapshot(sh, reason, "system"); err == nil {
				l.firstDirty = time.Time{}
				l.token, l.dirty, _ = s.store.Dirty(sh.Name)
			}
		}
	}
}

// untouched reports whether a share never contained anything.
func (s *Shares) untouched(name string) bool {
	es, err := os.ReadDir(filepath.Join(s.mount, kindSMB, name, "data"))
	if err != nil || len(es) > 0 {
		return false
	}
	snaps, err := s.store.Snapshots(name)
	return err == nil && len(snaps) == 0
}

// due decides whether a snapshot is needed and names the reason.
func (s *Shares) due(sh *Share, l *liveShare, statusKnown bool) string {
	idle := time.Since(l.lastChange)
	want := time.Duration(sh.IdleMinutes) * time.Minute
	switch {
	case idle >= want && l.open == 0 && statusKnown:
		return "auto"
	case !statusKnown && idle >= 3*want:
		return "auto"
	case time.Since(l.firstDirty) >= s.forceAfter:
		// A client that keeps a handle open or keeps writing must not be able to
		// postpone the snapshot forever.
		return "forced"
	}
	if sh.DailyAt != "" {
		now := s.clock.Now().UTC()
		if day := now.Format("2006-01-02"); l.lastDaily != day && now.Format("15:04") >= sh.DailyAt {
			l.lastDaily = day
			return "daily"
		}
	}
	return ""
}

// expire removes snapshots whose lock is over. The newest one always stays.
func (s *Shares) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := map[string]bool{}
	for _, r := range s.st.Recoveries {
		used[r.Share+"@"+r.Snapshot] = true
	}
	for _, sh := range s.st.Shares {
		snaps, err := s.store.Snapshots(sh.Name)
		if err != nil {
			continue
		}
		for i, sn := range snaps {
			if i == len(snaps)-1 || sn.Locked || used[sh.Name+"@"+sn.Name] {
				continue
			}
			if err := s.store.DestroySnapshot(sh.Name, sn.Name); err == nil {
				s.audit.Append(Event{Kind: "snapshot.expire", Actor: "system", Msg: "Snapshot " + sh.Name + "@" + sn.Name + " nach Ablauf entfernt"})
			}
		}
	}
}
