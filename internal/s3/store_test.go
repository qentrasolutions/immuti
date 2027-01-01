package s3

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"immuti/internal/guard"
)

// worm seals for real; crash makes it stop in the middle of a request.
type worm struct {
	s     *guard.Sealer
	root  string
	crash string // "", "before" or "during"
}

func (w *worm) Call(method string, in, out any) error {
	switch r := in.(type) {
	case guard.NameReq:
		return os.MkdirAll(filepath.Join(w.root, r.Name), 0o755)
	case guard.SealReq:
		if method == "Inspect" {
			rs, err := w.s.Inspect(r.Paths)
			out.(*guard.InspectResp).Retentions = rs
			return err
		}
		if w.crash == "before" {
			return errors.New("crash")
		}
		if err := w.s.Seal(r.Paths, r.Retention); err != nil {
			return err
		}
		if w.crash == "during" {
			return errors.New("crash")
		}
	case guard.HoldReq:
		return w.s.SetHold(r.Paths, r.Hold)
	case guard.RemoveReq:
		return w.s.Remove(r.Paths)
	}
	return nil
}

// TestCrash checks that an interrupted upload is either completed or leaves
// nothing behind, with the index intact and with the index lost.
func TestCrash(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	for _, crash := range []string{"before", "during"} {
		for _, lost := range []bool{false, true} {
			t.Run(crash+map[bool]string{true: "-index-lost"}[lost], func(t *testing.T) {
				dir := t.TempDir()
				root, idx := filepath.Join(dir, "s3"), filepath.Join(dir, "index")
				os.Mkdir(root, 0o755)
				now := time.Now()
				sl, err := guard.NewSealer(root, 0, func() time.Time { return now })
				if err != nil {
					t.Skip(err)
				}
				defer sl.Close()
				w := &worm{s: sl, root: root}
				st, err := OpenStore(root, idx, w)
				if err != nil {
					t.Fatal(err)
				}
				b := Bucket{Name: "bkt", Versioning: "Enabled", ObjectLock: true}
				if err := st.CreateBucket(b, ""); err != nil {
					t.Fatal(err)
				}
				until := now.Add(time.Hour)
				lock := guard.Retention{Mode: guard.ModeCompliance, Until: until}
				put := func(key string) (string, error) {
					v := &Version{Key: key, Retention: lock}
					err := st.Put(b, v, strings.NewReader("data"), nil)
					return v.ID, err
				}
				ok, err := put("ok")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { now = until.Add(time.Hour); sl.Remove([]string{"bkt/" + verFile(ok)}) }()
				w.crash = crash
				id, err := put("broken")
				if err == nil {
					t.Fatal("crashed upload was acknowledged")
				}
				st.Close()
				w.crash = ""
				if lost {
					os.RemoveAll(idx)
				}
				if st, err = OpenStore(root, idx, w); err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				if _, err := st.Get("bkt", "ok", ""); err != nil {
					t.Errorf("acknowledged object: %v", err)
				}
				_, err = os.Stat(st.path("bkt", verFile(id)))
				v, gerr := st.Get("bkt", "broken", "")
				if crash == "before" && (err == nil || gerr == nil) {
					t.Errorf("unsealed upload left behind: file %v, index %v", err, gerr)
				}
				if crash == "during" {
					if gerr != nil || !v.Retention.Until.Equal(until) {
						t.Errorf("sealed upload is not visible: %v", gerr)
					}
					defer func() { now = until.Add(time.Hour); sl.Remove([]string{"bkt/" + verFile(id)}) }()
				}
				n := 0
				st.scan([]byte("i/"), func(_, _ []byte) error { n++; return nil })
				if n != 0 {
					t.Errorf("%d intents left", n)
				}
			})
		}
	}
}

// TestCleanup checks which old versions are purged, and that locks win.
func TestCleanup(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "s3")
	os.Mkdir(root, 0o755)
	now := time.Now()
	sl, err := guard.NewSealer(root, 0, func() time.Time { return now })
	if err != nil {
		t.Skip(err)
	}
	defer sl.Close()
	st, err := OpenStore(root, filepath.Join(dir, "index"), &worm{s: sl, root: root})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b := Bucket{Name: "bkt", Versioning: "Enabled", ObjectLock: true, KeepDays: 10}
	if err := st.CreateBucket(b, ""); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	defer func() { // sealed files would outlive the temporary directory
		now = now.Add(999 * day)
		es, _, _ := st.List("bkt", ListQuery{Max: 1000, Versions: true})
		for _, e := range es {
			sl.Remove([]string{"bkt/" + verFile(e.Version.ID)})
		}
	}()
	put := func(key string, lock time.Duration, hold bool) *Version {
		v := &Version{Key: key, Retention: guard.Retention{Hold: hold}}
		if lock > 0 {
			v.Retention.Mode, v.Retention.Until = guard.ModeCompliance, now.Add(lock)
		}
		if err := st.Put(b, v, strings.NewReader("data"), nil); err != nil {
			t.Fatal(err)
		}
		return v
	}
	del := func(key string) {
		if _, err := st.Delete(b, key, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	put("current", 0, false) // never replaced
	put("twice", 0, false)   // one old version
	put("twice", 0, false)
	put("gone", 0, false) // deleted
	del("gone")
	put("locked", 30*day, false) // deleted, but locked for longer
	del("locked")
	held := put("held", 0, true)
	del("held")
	for _, k := range []string{"m", "m/1", "m/2"} { // neighbours of a deleted key
		put(k, 0, false)
	}
	del("m/1")
	count := func() string {
		es, _, err := st.List("bkt", ListQuery{Max: 1000, Versions: true})
		if err != nil {
			t.Fatal(err)
		}
		var ks []string
		for _, e := range es {
			k := e.Version.Key
			if e.Version.DeleteMarker {
				k += "!"
			}
			ks = append(ks, k)
		}
		return strings.Join(ks, " ")
	}
	run := func(after time.Duration, want string) {
		t.Helper()
		n := now
		now = now.Add(after)
		if _, _, err := st.Cleanup(context.Background(), b, now); err != nil {
			t.Fatal(err)
		}
		if got := count(); got != want {
			t.Errorf("after %v:\n got %s\nwant %s", after, got, want)
		}
		now = n
	}
	all := count()
	run(9*day, all)
	off := b
	off.KeepDays = 0
	if n, _, _ := st.Cleanup(context.Background(), off, now.Add(99*day)); n != 0 {
		t.Error("cleanup ran although it is off")
	}
	// The index claims the lock is over, the guard still has it.
	if n, _, err := st.Cleanup(context.Background(), b, now.Add(31*day)); err != nil || n != 5 {
		t.Errorf("with a wrong clock in the service: %d purged, %v", n, err)
	}
	run(11*day, "current held! held locked! locked m m/2 twice")
	run(31*day, "current held! held m m/2 twice")
	if s := st.Stats("bkt"); s.Objects != 6 || s.Bytes != 20 {
		t.Errorf("stats %+v", s)
	}
	if err := st.SetHold(b, "held", held.ID, false); err != nil {
		t.Fatal(err)
	}
	run(31*day, "current m m/2 twice")
}
