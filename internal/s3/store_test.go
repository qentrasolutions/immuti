package s3

import (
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
