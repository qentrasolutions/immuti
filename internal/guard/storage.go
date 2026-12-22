package guard

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Storage abstracts the pool. zfsStorage is the product; dirStorage emulates it
// with plain directories for development and API tests without ZFS.
type Storage interface {
	Open() error // import, unlock and mount; ok if no pool exists yet
	Status() PoolStatus
	Create(PoolSpec) (recoveryKey string, err error)
	Import(recoveryKey string) error
	Replace(old, new string) error
	AddSpare(disk string) error
	Scrub() error

	CreateDataset(kind, name string, quota int64) error
	SetQuota(kind, name string, quota int64) error
	DestroyDataset(kind, name string) error
	Usage(kind, name string) (Usage, error)
	List(kind string) ([]string, error)

	Snapshot(share, name string, until time.Time) error
	Snapshots(share string) ([]Snapshot, error)
	SetRetainUntil(share, name string, until time.Time) error
	DestroySnapshot(share, name string) error
	// Dirty returns a value that changes with every write, and whether there
	// are changes since the last snapshot.
	Dirty(share string) (token string, dirty bool, err error)
	Clone(share, snap, name string, writable bool) error
	DestroyClone(name string) error
}

const (
	kindS3       = "s3"
	kindSMB      = "smb"
	kindRecovery = "recovery"
	kindSystem   = "system"
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	snapRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}$`)
	diskRe = regexp.MustCompile(`^/dev/disk/by-(id|path)/[A-Za-z0-9._:+@=-]+$`)
)

// ValidName restricts dataset names; it matches the S3 bucket naming rules.
func ValidName(n string) bool { return nameRe.MatchString(n) && !strings.Contains(n, "..") }

// dirStorage is the development backend.
type dirStorage struct {
	root string
	now  func() time.Time
}

func (d *dirStorage) p(e ...string) string { return filepath.Join(append([]string{d.root}, e...)...) }

func (d *dirStorage) Open() error {
	for _, k := range []string{kindS3, kindSMB, kindRecovery, kindSystem, "snap"} {
		if err := os.MkdirAll(d.p(k), 0o755); err != nil {
			return err
		}
	}
	return nil
}

func (d *dirStorage) Status() PoolStatus {
	size, free := statfs(d.root)
	return PoolStatus{Exists: true, State: "ONLINE", StatusMsg: "Entwicklungsmodus ohne ZFS: keine Redundanz, keine Verschlüsselung",
		Size: size, Used: size - free, Available: free, Vdevs: []Vdev{}, CheckedAt: time.Now()}
}
func (d *dirStorage) Create(PoolSpec) (string, error) {
	return "", errf(CodeState, "Im Entwicklungsmodus nicht verfügbar")
}
func (d *dirStorage) Import(string) error {
	return errf(CodeState, "Im Entwicklungsmodus nicht verfügbar")
}
func (d *dirStorage) Replace(string, string) error {
	return errf(CodeState, "Im Entwicklungsmodus nicht verfügbar")
}
func (d *dirStorage) AddSpare(string) error {
	return errf(CodeState, "Im Entwicklungsmodus nicht verfügbar")
}
func (d *dirStorage) Scrub() error { return nil }

func (d *dirStorage) CreateDataset(kind, name string, _ int64) error {
	err := os.Mkdir(d.p(kind, name), 0o755)
	if os.IsExist(err) {
		return errf(CodeExists, "%s existiert bereits", name)
	}
	return err
}
func (d *dirStorage) SetQuota(string, string, int64) error { return nil }
func (d *dirStorage) DestroyDataset(kind, name string) error {
	return os.RemoveAll(d.p(kind, name))
}
func (d *dirStorage) Usage(kind, name string) (Usage, error) {
	var u Usage
	err := filepath.WalkDir(d.p(kind, name), func(_ string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			if i, err := e.Info(); err == nil {
				u.Used += i.Size()
			}
		}
		return nil
	})
	_, u.Available = statfs(d.root)
	return u, err
}
func (d *dirStorage) List(kind string) ([]string, error) {
	es, err := os.ReadDir(d.p(kind))
	out := []string{}
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out, err
}

func (d *dirStorage) Snapshot(share, name string, until time.Time) error {
	dst := d.p("snap", share, name)
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if _, err := run(10*time.Minute, "cp", "-a", "--reflink=auto", d.p(kindSMB, share)+"/.", dst+"/fs"); err != nil {
		return err
	}
	if token, _, err := d.Dirty(share); err == nil {
		os.WriteFile(d.p("snap", "."+share), []byte(token), 0o600)
	}
	return d.SetRetainUntil(share, name, until)
}
func (d *dirStorage) SetRetainUntil(share, name string, until time.Time) error {
	return atomicWrite(d.p("snap", share, name, "until"), []byte(until.UTC().Format(time.RFC3339)), 0o600)
}
func (d *dirStorage) Snapshots(share string) ([]Snapshot, error) {
	es, _ := os.ReadDir(d.p("snap", share))
	out := []Snapshot{}
	for _, e := range es {
		s := Snapshot{Share: share, Name: e.Name(), Locked: true}
		if i, err := e.Info(); err == nil {
			s.Created = i.ModTime()
		}
		if b, err := os.ReadFile(d.p("snap", share, e.Name(), "until")); err == nil {
			s.RetainUntil, _ = time.Parse(time.RFC3339, string(b))
			s.Locked = s.RetainUntil.After(d.now())
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
func (d *dirStorage) DestroySnapshot(share, name string) error {
	return os.RemoveAll(d.p("snap", share, name))
}
func (d *dirStorage) Dirty(share string) (string, bool, error) {
	var newest time.Time
	var size int64
	filepath.WalkDir(d.p(kindSMB, share), func(_ string, e os.DirEntry, err error) error {
		if err == nil {
			if i, err := e.Info(); err == nil {
				size += i.Size()
				if i.ModTime().After(newest) {
					newest = i.ModTime()
				}
			}
		}
		return nil
	})
	token := newest.Format(time.RFC3339Nano) + "/" + time.Duration(size).String()
	b, _ := os.ReadFile(d.p("snap", "."+share))
	return token, string(b) != token, nil
}
func (d *dirStorage) Clone(share, snap, name string, _ bool) error {
	_, err := run(10*time.Minute, "cp", "-a", "--reflink=auto", d.p("snap", share, snap, "fs"), d.p(kindRecovery, name))
	return err
}
func (d *dirStorage) DestroyClone(name string) error { return os.RemoveAll(d.p(kindRecovery, name)) }
