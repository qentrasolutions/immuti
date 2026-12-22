package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	xattrRetention = "trusted.immuti.retention"
	flagImmutable  = 0x10 // FS_IMMUTABLE_FL
	flagAppend     = 0x20 // FS_APPEND_FL
)

// Sealer applies and enforces WORM records on files below root.
//
// A sealed file belongs to root, carries its retention in a trusted.* xattr
// (writable only with CAP_SYS_ADMIN) and has the immutable inode flag, which
// makes the kernel refuse write, truncate, rename and unlink, including through
// descriptors that were opened before sealing.
type Sealer struct {
	root  string
	fd    int
	now   func() time.Time
	owner int // gid that may read sealed files
	// mu serialises the windows in which the immutable flag is lifted.
	mu sync.Mutex
}

func NewSealer(root string, gid int, now func() time.Time) (*Sealer, error) {
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	s := &Sealer{root: root, fd: fd, now: now, owner: gid}
	if err := s.selfTest(); err != nil {
		s.Close()
		return nil, fmt.Errorf("WORM-Selbsttest: %w", err)
	}
	return s, nil
}

// selfTest seals a file and checks that even root cannot change it. The guard
// must not accept data when kernel, filesystem or sandbox do not enforce this.
func (s *Sealer) selfTest() error {
	const name = ".selftest"
	p := filepath.Join(s.root, name)
	if f, err := os.Open(p); err == nil { // left over from a crash
		setFlag(int(f.Fd()), flagImmutable, false)
		f.Close()
		os.Remove(p)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		return err
	}
	err := s.Seal([]string{name}, Retention{})
	if err == nil && os.Remove(p) == nil {
		return errors.New("versiegelte Datei ließ sich löschen")
	}
	if f, e := os.Open(p); e == nil {
		if err == nil {
			_, sealed, e := readRetention(int(f.Fd()))
			if e != nil || !sealed {
				err = errors.New("Aufbewahrungsdatensatz fehlt")
			}
		}
		if e := setFlag(int(f.Fd()), flagImmutable, false); err == nil {
			err = e
		}
		f.Close()
	}
	if e := os.Remove(p); err == nil {
		err = e
	}
	return err
}

func (s *Sealer) Close() { unix.Close(s.fd) }

func cleanRel(p string) error {
	if p == "" || p != filepath.Clean(p) || filepath.IsAbs(p) || p == "." || strings.HasPrefix(p, "..") || strings.ContainsRune(p, 0) {
		return errf(CodeInvalid, "ungültiger Pfad")
	}
	return nil
}

func (s *Sealer) open(rel string, flags uint64) (*os.File, error) {
	if err := cleanRel(rel); err != nil {
		return nil, err
	}
	if flags&unix.O_PATH == 0 { // openat2 rejects the combination
		flags |= unix.O_NONBLOCK
	}
	fd, err := unix.Openat2(s.fd, rel, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if errors.Is(err, unix.ENOENT) {
		return nil, errf(CodeNotFound, "Datei nicht gefunden")
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rel), nil
}

func (s *Sealer) openRegular(rel string) (*os.File, error) {
	f, err := s.open(rel, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		f.Close()
		return nil, errf(CodeInvalid, "keine reguläre Datei")
	}
	return f, nil
}

func setFlag(fd int, flag int, on bool) error {
	cur, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	next := cur &^ flag
	if on {
		next = cur | flag
	}
	if next == cur {
		return nil
	}
	return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, next)
}

func readRetention(fd int) (r Retention, sealed bool, err error) {
	buf := make([]byte, 512)
	n, err := unix.Fgetxattr(fd, xattrRetention, buf)
	if errors.Is(err, unix.ENODATA) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	// An unreadable record must never be treated as "no retention".
	if err := json.Unmarshal(buf[:n], &r); err != nil {
		return r, true, errf(CodeLocked, "Aufbewahrungsdatensatz beschädigt, Datei bleibt gesperrt")
	}
	return r, true, nil
}

func writeRetention(fd int, r Retention) error {
	r.Until = r.Until.UTC()
	b, _ := json.Marshal(r)
	return unix.Fsetxattr(fd, xattrRetention, b, 0)
}

func validRetention(r Retention, now time.Time) error {
	if r.Mode == "" {
		if !r.Until.IsZero() {
			return errf(CodeInvalid, "Aufbewahrungsmodus fehlt")
		}
		return nil
	}
	if r.Mode != ModeCompliance && r.Mode != ModeGovernance {
		return errf(CodeInvalid, "unbekannter Aufbewahrungsmodus")
	}
	if r.Until.After(now.AddDate(100, 0, 1)) {
		return errf(CodeInvalid, "Aufbewahrungsfrist zu lang")
	}
	return nil
}

// Seal makes files immutable. It returns only after data and WORM record are
// on stable storage, so a successful return means "immutable now".
func (s *Sealer) Seal(paths []string, r Retention) error {
	if err := validRetention(r, s.now()); err != nil {
		return err
	}
	dirs := map[string]bool{}
	for _, p := range paths {
		if err := s.sealOne(p, r); err != nil {
			return err
		}
		dirs[filepath.Dir(p)] = true
	}
	for d := range dirs {
		if d == "." {
			continue
		}
		f, err := s.open(d, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Sealer) sealOne(rel string, r Retention) error {
	f, err := s.openRegular(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	fd := int(f.Fd())
	_, sealed, err := readRetention(fd)
	if err != nil {
		return err
	}
	if sealed {
		// Completing an interrupted request again; only ever tightens.
		return s.extendOne(rel, r)
	}
	if err := unix.Fchown(fd, 0, s.owner); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o440); err != nil {
		return err
	}
	if err := writeRetention(fd, r); err != nil {
		return err
	}
	if err := setFlag(fd, flagImmutable, true); err != nil {
		return err
	}
	return f.Sync()
}

// CheckExtend validates a retention change. Changes may only tighten.
func CheckExtend(old, new Retention, now time.Time) error {
	active := old.Mode != "" && old.Until.After(now)
	if !active {
		return nil
	}
	if new.Until.Before(old.Until) {
		return errf(CodeLocked, "Aufbewahrungsfrist darf nicht verkürzt werden")
	}
	if old.Mode == ModeCompliance && new.Mode != ModeCompliance {
		return errf(CodeLocked, "Compliance-Modus darf nicht aufgehoben werden")
	}
	return nil
}

// Extend changes the retention on all files, or on none if any file refuses.
func (s *Sealer) Extend(paths []string, r Retention) error {
	if err := validRetention(r, s.now()); err != nil {
		return err
	}
	for _, p := range paths {
		f, err := s.openRegular(p)
		if err != nil {
			return err
		}
		old, _, err := readRetention(int(f.Fd()))
		f.Close()
		if err != nil {
			return err
		}
		if err := CheckExtend(old, r, s.now()); err != nil {
			return err
		}
	}
	for _, p := range paths {
		if err := s.extendOne(p, r); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sealer) extendOne(rel string, r Retention) error {
	return s.modify(rel, func(old Retention) (Retention, error) {
		if err := CheckExtend(old, r, s.now()); err != nil {
			return old, err
		}
		r.Hold = r.Hold || old.Hold
		return r, nil
	})
}

// SetHold switches the legal hold.
func (s *Sealer) SetHold(paths []string, hold bool) error {
	for _, p := range paths {
		if err := s.modify(p, func(old Retention) (Retention, error) {
			old.Hold = hold
			return old, nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sealer) modify(rel string, fn func(Retention) (Retention, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.openRegular(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	fd := int(f.Fd())
	old, sealed, err := readRetention(fd)
	if err != nil {
		return err
	}
	if !sealed {
		return errf(CodeInvalid, "Datei ist nicht versiegelt")
	}
	next, err := fn(old)
	if err != nil {
		return err
	}
	if next == old {
		return setFlag(fd, flagImmutable, true)
	}
	if err := setFlag(fd, flagImmutable, false); err != nil {
		return err
	}
	werr := writeRetention(fd, next)
	if err := setFlag(fd, flagImmutable, true); err != nil {
		return err
	}
	if werr != nil {
		return werr
	}
	return f.Sync()
}

func locked(r Retention, now time.Time) error {
	if r.Hold {
		return errf(CodeLocked, "Objekt steht unter Legal Hold")
	}
	if r.Mode != "" && r.Until.After(now) {
		return errf(CodeLocked, "Objekt ist bis %s unveränderbar", r.Until.UTC().Format(time.RFC3339))
	}
	return nil
}

// Remove deletes files whose retention is over. If any file is still locked,
// nothing is removed.
func (s *Sealer) Remove(paths []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	files := make([]*os.File, len(paths))
	defer func() {
		for _, f := range files {
			if f != nil {
				f.Close()
			}
		}
	}()
	for i, p := range paths {
		f, err := s.openRegular(p)
		if IsCode(err, CodeNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		files[i] = f
		r, _, err := readRetention(int(f.Fd()))
		if err != nil {
			return err
		}
		if err := locked(r, now); err != nil {
			return err
		}
		if len(paths) > 512 { // keep the descriptor count bounded
			f.Close()
			files[i] = nil
		}
	}
	for i, p := range paths {
		f := files[i]
		if f == nil {
			var err error
			if f, err = s.openRegular(p); IsCode(err, CodeNotFound) {
				continue
			} else if err != nil {
				return err
			}
			files[i] = f
			// Reopened by path: a renamed parent directory may lead elsewhere now.
			r, _, err := readRetention(int(f.Fd()))
			if err != nil {
				return err
			}
			if err := locked(r, now); err != nil {
				return err
			}
		}
		// The flag is lifted on the very inode that was checked. If the path was
		// swapped in between, the kernel still refuses to unlink a sealed inode.
		if err := setFlag(int(f.Fd()), flagImmutable, false); err != nil {
			return err
		}
		dir, err := s.open(filepath.Dir(p), unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		err = unix.Unlinkat(int(dir.Fd()), filepath.Base(p), 0)
		dir.Close()
		f.Close()
		files[i] = nil
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

// Inspect returns the authoritative WORM records.
func (s *Sealer) Inspect(paths []string) ([]Retention, error) {
	out := make([]Retention, 0, len(paths))
	for _, p := range paths {
		f, err := s.openRegular(p)
		if err != nil {
			return nil, err
		}
		r, _, err := readRetention(int(f.Fd()))
		f.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Empty reports whether no regular file is left below rel.
func (s *Sealer) Empty(rel string) (bool, error) {
	if err := cleanRel(rel); err != nil {
		return false, err
	}
	empty := true
	err := filepath.WalkDir(filepath.Join(s.root, rel), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			empty = false
			return filepath.SkipAll
		}
		return nil
	})
	return empty, err
}
