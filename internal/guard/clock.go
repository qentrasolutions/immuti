package guard

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Clock is the time source for every retention decision.
//
// It does not follow the wall clock. It advances with CLOCK_BOOTTIME, which
// userspace cannot set, starting from the last persisted value. After a reboot
// the time spent powered off is unknown, so the clock resumes where it stopped
// and only an NTS-authenticated synchronisation may move it forward. Without
// one it lags behind, which can lengthen retention but never shorten it.
type Clock struct {
	mu       sync.Mutex
	file     string
	base     time.Time     // trusted time at bootAt
	bootAt   time.Duration // CLOCK_BOOTTIME at base
	anchored bool
	synced   bool
	jumpAt   time.Time // wall time right after the last unexplained jump
	offset   time.Duration
	haveOff  bool
	viol     int
	last     string

	// replaceable for tests
	boottime func() time.Duration
	wall     func() time.Time
	setWall  func(time.Time) error
	chrony   func() ChronyState
	onEvent  func(sev, msg string, data map[string]any)
}

type ChronyState struct {
	Synced     bool
	RefTime    time.Time     // time of the last clock update
	LastOffset time.Duration // correction estimated at that update
}

type clockFile struct {
	Trusted time.Time `json:"trusted"`
}

const (
	maxDivergence = 2 * time.Second
	clockTick     = time.Second
)

func realBoottime() time.Duration {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return time.Duration(ts.Nano())
}

func NewClock(file string, onEvent func(sev, msg string, data map[string]any)) (*Clock, error) {
	c := &Clock{file: file, boottime: realBoottime, wall: func() time.Time { return time.Now().Round(0) },
		setWall: func(t time.Time) error {
			ts := unix.NsecToTimespec(t.UnixNano())
			return unix.ClockSettime(unix.CLOCK_REALTIME, &ts)
		},
		chrony: queryChrony, onEvent: onEvent}
	return c, c.load()
}

func (c *Clock) load() error {
	c.bootAt = c.boottime()
	b, err := os.ReadFile(c.file)
	if os.IsNotExist(err) {
		// First start of a new system: nothing is protected yet.
		c.base = c.wall()
		return c.persist()
	}
	if err != nil {
		return err
	}
	var f clockFile
	if err := json.Unmarshal(b, &f); err != nil || f.Trusted.IsZero() {
		return errf(CodeState, "Zeitstatus %s ist beschädigt", c.file)
	}
	c.base = f.Trusted
	return nil
}

func (c *Clock) nowLocked() time.Time { return c.base.Add(c.boottime() - c.bootAt) }

// Now returns the trusted time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nowLocked()
}

// Ahead returns the later of wall and trusted time. New retention periods start
// here, so a lagging trusted clock cannot produce a period that looks too short.
func (c *Clock) Ahead() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, w := c.nowLocked(), c.wall()
	// An unconfirmed wall clock far in the future must not lock data for years.
	if w.After(t) && (c.anchored || w.Sub(t) < 30*24*time.Hour) {
		return w
	}
	return t
}

func (c *Clock) persist() error {
	b, _ := json.Marshal(clockFile{Trusted: c.nowLocked().UTC()})
	return atomicWrite(c.file, b, 0o600)
}

func (c *Clock) Status() ClockStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ClockStatus{Trusted: c.nowLocked(), Wall: c.wall(), Synced: c.synced, Anchored: c.anchored, Violations: c.viol, LastEvent: c.last}
}

func (c *Clock) event(sev, msg string, data map[string]any) {
	c.last = c.nowLocked().UTC().Format(time.RFC3339) + " " + msg
	if c.onEvent != nil {
		go c.onEvent(sev, msg, data)
	}
}

// tick runs once per second. queryNTS limits the more expensive chrony query.
func (c *Clock) tick(queryNTS bool) {
	var st ChronyState
	if queryNTS {
		st = c.chrony()
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	wall, boot := c.wall(), c.boottime()
	off := time.Duration(wall.UnixNano()) - boot
	jump := time.Duration(0)
	if c.haveOff {
		jump = off - c.offset
	}
	if abs(jump) > maxDivergence {
		c.jumpAt = wall
	}

	if queryNTS {
		if st.Synced != c.synced && !st.Synced {
			c.event("warning", "NTS-Zeitsynchronisation verloren", nil)
		}
		c.synced = st.Synced
		// A sample counts only if chrony confirmed the present wall clock after
		// the last jump and found it correct.
		confirmed := st.Synced && abs(st.LastOffset) < time.Second &&
			st.RefTime.After(c.jumpAt) && abs(wall.Sub(st.RefTime)) < 3*time.Hour
		if confirmed {
			diff := wall.Sub(c.nowLocked())
			switch {
			case !c.anchored:
				// Also backwards: a hardware clock set to local time may have been
				// ahead at the first start. Going back only lengthens retention.
				c.base, c.bootAt = wall, boot
				c.anchored = true
				c.offset, c.haveOff = off, true
				c.event("info", "Vertrauenszeit durch NTS bestätigt", map[string]any{"correction_seconds": int64(diff.Seconds())})
				c.persist()
			case diff > -maxDivergence && diff < maxDivergence:
				// Follow the small drift between boottime and authenticated time.
				c.base, c.bootAt = wall, boot
			}
		}
	}

	switch {
	case c.anchored:
		// Anchored: any larger difference is manipulation. Undo it.
		if want := c.nowLocked(); abs(wall.Sub(want)) > maxDivergence {
			c.revert(wall, want)
			return
		}
	case abs(jump) > maxDivergence:
		// Not anchored: chrony itself may be performing its initial step. The
		// trusted clock is unaffected either way; report but do not fight chrony.
		if !c.chronyStepping() {
			c.revert(wall, wall.Add(-jump))
			return
		}
	}
	c.offset, c.haveOff = off, true
}

func (c *Clock) chronyStepping() bool {
	st := c.chrony()
	return st.Synced
}

func (c *Clock) revert(wall, want time.Time) {
	c.viol++
	err := c.setWall(want)
	data := map[string]any{"rejected": wall.UTC(), "restored": want.UTC()}
	msg := "Manipulation der Systemzeit erkannt und zurückgesetzt"
	if err != nil {
		msg = "Manipulation der Systemzeit erkannt; Vertrauenszeit bleibt unverändert"
		data["error"] = err.Error()
	}
	c.event("critical", msg, data)
	w := c.wall()
	c.offset, c.haveOff = time.Duration(w.UnixNano())-c.boottime(), true
	c.jumpAt = w
}

// Run keeps the clock going until ctx ends.
func (c *Clock) Run(ctx context.Context) {
	t := time.NewTicker(clockTick)
	defer t.Stop()
	for i := 0; ; i++ {
		c.tick(i%10 == 0)
		if i%10 == 0 {
			c.mu.Lock()
			c.persist()
			c.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			c.mu.Lock()
			c.persist()
			c.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// queryChrony asks chronyd. The appliance's chrony.conf (read-only image) sets
// "authselectmode require", so a synchronised state implies NTS sources.
func queryChrony() ChronyState {
	out, err := run(2*time.Second, "chronyc", "-n", "-c", "tracking")
	if err != nil {
		return ChronyState{}
	}
	rec, err := csv.NewReader(strings.NewReader(out)).Read()
	if err != nil || len(rec) < 14 {
		return ChronyState{}
	}
	ref, _ := strconv.ParseFloat(rec[3], 64)
	last, _ := strconv.ParseFloat(rec[5], 64)
	return ChronyState{
		Synced:     rec[13] == "Normal" && rec[0] != "7F7F0101" && rec[0] != "00000000",
		RefTime:    time.Unix(0, int64(ref*1e9)),
		LastOffset: time.Duration(last * 1e9),
	}
}

func atomicWrite(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(mode); err == nil {
		if _, err = tmp.Write(b); err == nil {
			err = tmp.Sync()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
