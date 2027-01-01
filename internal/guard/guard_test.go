package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// newSealer needs root and a filesystem with trusted xattrs and inode flags.
func newSealer(t *testing.T, now *time.Time) (*Sealer, string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "b"), 0o755)
	s, err := NewSealer(dir, 0, func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
			if f, err := os.Open(p); err == nil && !d.IsDir() {
				setFlag(int(f.Fd()), flagImmutable, false)
				f.Close()
			}
			return nil
		})
		s.Close()
	})
	return s, dir
}

func put(t *testing.T, dir, rel string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.WriteFile(p, []byte("data"), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantLocked(t *testing.T, what string, err error) {
	t.Helper()
	if !IsCode(err, CodeLocked) {
		t.Errorf("%s: got %v, want a locked error", what, err)
	}
}

func TestSealBlocksRoot(t *testing.T) {
	now := time.Now()
	s, dir := newSealer(t, &now)
	p := put(t, dir, "b/x")
	early, err := os.OpenFile(p, os.O_WRONLY, 0) // descriptor opened before sealing
	if err != nil {
		t.Fatal(err)
	}
	defer early.Close()
	if err := s.Seal([]string{"b/x"}, Retention{Mode: ModeCompliance, Until: now.AddDate(0, 0, 14)}); err != nil {
		t.Fatal(err)
	}
	if _, err := early.Write([]byte("evil")); err == nil {
		t.Error("write through an old descriptor succeeded")
	}
	if err := os.WriteFile(p, []byte("evil"), 0); err == nil {
		t.Error("overwrite succeeded")
	}
	if err := os.Remove(p); err == nil {
		t.Error("unlink succeeded")
	}
	if err := os.Rename(p, p+"2"); err == nil {
		t.Error("rename succeeded")
	}
	if err := unix.Setxattr(p, xattrRetention, []byte("{}"), 0); err == nil {
		t.Error("changing the retention record succeeded")
	}
	if b, _ := os.ReadFile(p); string(b) != "data" {
		t.Errorf("content changed: %q", b)
	}
}

func TestRetentionRules(t *testing.T) {
	now := time.Now()
	s, dir := newSealer(t, &now)
	put(t, dir, "b/x")
	put(t, dir, "b/free")
	until := now.AddDate(0, 0, 14)
	if err := s.Seal([]string{"b/x"}, Retention{Mode: ModeCompliance, Until: until}); err != nil {
		t.Fatal(err)
	}
	if err := s.Seal([]string{"b/free"}, Retention{}); err != nil {
		t.Fatal(err)
	}
	wantLocked(t, "remove", s.Remove([]string{"b/x"}))
	wantLocked(t, "remove with an unlocked file first", s.Remove([]string{"b/free", "b/x"}))
	if _, err := os.Stat(filepath.Join(dir, "b/free")); err != nil {
		t.Error("a refused request must not remove anything")
	}
	wantLocked(t, "shorten", s.Extend([]string{"b/x"}, Retention{Mode: ModeCompliance, Until: until.Add(-time.Second)}))
	wantLocked(t, "clear", s.Extend([]string{"b/x"}, Retention{}))
	wantLocked(t, "governance", s.Extend([]string{"b/x"}, Retention{Mode: ModeGovernance, Until: until.AddDate(1, 0, 0)}))
	wantLocked(t, "seal again shorter", s.Seal([]string{"b/x"}, Retention{Mode: ModeCompliance, Until: until.Add(-time.Hour)}))
	if err := s.Extend([]string{"b/x"}, Retention{Mode: ModeCompliance, Until: until.AddDate(0, 0, 7)}); err != nil {
		t.Errorf("extend: %v", err)
	}
	now = until.Add(time.Hour)
	wantLocked(t, "remove after the old date", s.Remove([]string{"b/x"}))
	now = until.AddDate(0, 0, 8)
	if err := s.SetHold([]string{"b/x"}, true); err != nil {
		t.Fatal(err)
	}
	wantLocked(t, "remove under legal hold", s.Remove([]string{"b/x"}))
	if err := s.SetHold([]string{"b/x"}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove([]string{"b/x"}); err != nil {
		t.Errorf("remove after expiry: %v", err)
	}
}

func TestPathsStayInside(t *testing.T) {
	now := time.Now()
	s, dir := newSealer(t, &now)
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("x"), 0o600)
	os.Symlink(outside, filepath.Join(dir, "b/link"))
	os.Symlink(filepath.Dir(outside), filepath.Join(dir, "d"))
	for _, p := range []string{"../secret", "/etc/passwd", "b/link", "d/secret", "b/../../x", "", "b"} {
		if err := s.Remove([]string{p}); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("file outside the root was touched")
	}
}

type fakeTime struct {
	boot time.Duration
	wall time.Time
	ntp  ChronyState
	set  int
}

func (f *fakeTime) pass(d time.Duration) { f.boot += d; f.wall = f.wall.Add(d) }

func newTestClock(t *testing.T, f *fakeTime, file string) *Clock {
	t.Helper()
	c := &Clock{file: file, boottime: func() time.Duration { return f.boot }, wall: func() time.Time { return f.wall },
		setWall: func(x time.Time) error { f.wall = x; f.set++; return nil }, chrony: func() ChronyState { return f.ntp }}
	if err := c.load(); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeTime) sync() { f.ntp = ChronyState{Synced: true, RefTime: f.wall} }

func TestClockRejectsJumps(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "clock")
	f := &fakeTime{boot: time.Minute, wall: start}
	c := newTestClock(t, f, file)
	f.sync()
	c.tick(true)
	f.pass(time.Second)
	f.sync()
	c.tick(true)
	if !c.anchored {
		t.Fatal("clock not anchored by NTS")
	}
	for _, jump := range []time.Duration{10 * 365 * 24 * time.Hour, -48 * time.Hour} {
		f.wall = f.wall.Add(jump)
		f.pass(time.Second)
		before := c.Now()
		c.tick(true)
		if abs(c.Now().Sub(before)) > time.Second || abs(f.wall.Sub(c.Now())) > time.Second {
			t.Errorf("jump %v: trusted %v, wall %v", jump, c.Now(), f.wall)
		}
	}
	if c.viol != 2 {
		t.Errorf("violations = %d", c.viol)
	}
	if c.Now().After(start.Add(time.Minute)) {
		t.Errorf("trusted clock ran ahead: %v", c.Now())
	}
}

func TestClockAfterReboot(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	file := filepath.Join(t.TempDir(), "clock")
	f := &fakeTime{boot: time.Minute, wall: start}
	c := newTestClock(t, f, file)
	f.pass(time.Hour)
	c.persist()

	// The hardware clock was moved ten years ahead while powered off.
	f2 := &fakeTime{boot: 5 * time.Second, wall: start.AddDate(10, 0, 0)}
	c = newTestClock(t, f2, file)
	for i := 0; i < 30; i++ {
		f2.pass(time.Second)
		c.tick(i%10 == 0)
	}
	if c.Now().After(start.Add(2 * time.Hour)) {
		t.Fatalf("the hardware clock moved trusted time to %v", c.Now())
	}
	if a := c.Ahead(); a.After(start.Add(2 * time.Hour)) {
		t.Errorf("new retention would start at %v", a)
	}
	// chrony corrects to the real time, two days after shutdown.
	f2.wall = start.AddDate(0, 0, 2)
	f2.ntp = ChronyState{Synced: true, RefTime: f2.wall, LastOffset: -10 * 365 * 24 * time.Hour}
	c.tick(true)
	f2.pass(time.Second)
	f2.sync()
	c.tick(true)
	if !c.anchored || abs(c.Now().Sub(f2.wall)) > time.Second {
		t.Errorf("NTS time not adopted: %v", c.Now())
	}
}

// A hardware clock in local time is one or two hours ahead at the first start.
func TestClockLocalTimeAtFirstStart(t *testing.T) {
	real := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	f := &fakeTime{boot: time.Minute, wall: real.Add(2 * time.Hour)}
	c := newTestClock(t, f, filepath.Join(t.TempDir(), "clock"))
	c.tick(true)
	f.pass(time.Second)
	f.wall = real.Add(time.Second) // chrony's first step
	f.ntp = ChronyState{Synced: true, RefTime: f.wall, LastOffset: -2 * time.Hour}
	c.tick(true)
	for i := 0; i < 20; i++ {
		f.pass(time.Second)
		f.sync()
		c.tick(i%10 == 0)
	}
	if !c.anchored || c.viol != 0 || abs(c.Now().Sub(real)) > time.Minute || abs(f.wall.Sub(real)) > time.Minute {
		t.Errorf("anchored %v, violations %d, trusted %v, wall %v", c.anchored, c.viol, c.Now(), f.wall)
	}
}

func TestClockStepAfterSyncBeforeAnchor(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := &fakeTime{boot: time.Minute, wall: start}
	c := newTestClock(t, f, filepath.Join(t.TempDir(), "clock"))
	c.tick(false)
	f.pass(time.Second)
	f.sync()                          // chrony has just synchronised ...
	f.wall = f.wall.AddDate(10, 0, 0) // ... and somebody sets the clock
	c.tick(true)
	f.pass(time.Second)
	c.tick(true)
	if c.Now().After(start.Add(time.Minute)) {
		t.Fatalf("manual step was adopted: %v", c.Now())
	}
}

func TestParseStatus(t *testing.T) {
	out := `  pool: immuti
 state: DEGRADED
status: One or more devices has been removed by the administrator.
	Sufficient replicas exist for the pool to continue functioning in a
	degraded state.
action: Online the device using zpool online' or replace the device with
	'zpool replace'.
  scan: scrub repaired 0B in 00:00:01 with 0 errors on Tue Dec 22 10:00:00 2026
config:

	NAME                              STATE     READ WRITE CKSUM
	immuti                            DEGRADED     0     0     0
	  raidz2-0                        DEGRADED     0     0     0
	    /dev/disk/by-id/virtio-d0-part1  ONLINE       0     0     0
	    /dev/disk/by-id/virtio-d1-part1  REMOVED      0     3     0
	    replacing-2                   DEGRADED     0     0     0
	      1234567890                  UNAVAIL      0     0     0  was /dev/disk/by-id/virtio-d2-part1
	      /dev/disk/by-id/virtio-d5-part1  ONLINE       0     0     0  (resilvering)
	    /dev/disk/by-id/virtio-d3-part1  ONLINE       0     0     0
	logs
	  /dev/disk/by-id/nvme-a-part1    ONLINE       0     0     0
	spares
	  /dev/disk/by-id/virtio-d9-part1  AVAIL

errors: No known data errors
`
	st := parseStatus(out)
	if st.State != "DEGRADED" || !strings.Contains(st.StatusMsg, "degraded state") || !strings.HasPrefix(st.Scan, "scrub repaired") || st.Errors != "No known data errors" {
		t.Errorf("%+v", st)
	}
	var got []string
	for _, v := range st.Vdevs {
		if v.Leaf {
			if (v.Role == "data") != (v.Group == "raidz2-0") {
				t.Errorf("%s is in group %q", v.Name, v.Group)
			}
			got = append(got, v.Role+":"+filepath.Base(v.Name)+":"+v.State)
		}
	}
	want := "data:virtio-d0-part1:ONLINE data:virtio-d1-part1:REMOVED data:1234567890:UNAVAIL data:virtio-d5-part1:ONLINE data:virtio-d3-part1:ONLINE logs:nvme-a-part1:ONLINE spares:virtio-d9-part1:AVAIL"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestAuditChain(t *testing.T) {
	dir := t.TempDir()
	now := time.Now
	a, err := NewAudit(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		a.Append(Event{Kind: "t", Msg: "Ä <&> \u2028", Data: map[string]any{"n": i, "u": time.Now()}})
	}
	a, _ = NewAudit(dir, now) // restart continues the chain
	a.Append(Event{Kind: "t", Msg: "after restart"})
	if v := a.Verify(); !v.OK || v.Records != 6 {
		t.Fatalf("%+v", v)
	}
	p := a.files()[0]
	f, _ := os.Open(p)
	setFlag(int(f.Fd()), flagAppend, false)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"n":2`, `"n":7`, 1)), 0o600)
	if v := a.Verify(); v.OK {
		t.Error("manipulation not detected")
	}
	os.WriteFile(p, []byte(string(b)[strings.Index(string(b), "\n")+1:]), 0o600)
	if v := a.Verify(); v.OK {
		t.Error("removed record not detected")
	}
}

func TestPoolArgs(t *testing.T) {
	d := func(n int) (out []string) {
		for i := 0; i < n; i++ {
			out = append(out, string(rune('a'+i)))
		}
		return
	}
	for _, c := range []struct {
		s    PoolSpec
		want string
	}{
		{PoolSpec{Level: "raidz2", Data: d(4)}, "raidz2 a b c d"},
		{PoolSpec{Level: "mirror", Data: d(5)}, "mirror a b mirror c d e"},
		{PoolSpec{Level: "mirror", Data: d(4), Slog: []string{"x", "y"}, Spares: []string{"s"}}, "mirror a b mirror c d log mirror x y spare s"},
		{PoolSpec{Level: "raidz2", Data: d(3)}, ""},
		{PoolSpec{Level: "raidz1", Data: d(4)}, ""},
		{PoolSpec{Level: "raidz2", Data: d(14)}, "raidz2 a b c d e f g raidz2 h i j k l m n"},
	} {
		v, _ := poolArgs(c.s)
		if strings.Join(v, " ") != c.want {
			t.Errorf("%s/%d: %v", c.s.Level, len(c.s.Data), v)
		}
	}
}
