package guard

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Audit is an append-only log. Every record contains the hash of its
// predecessor, so removed or changed records are detectable. The files carry
// the append-only inode flag and get the immutable flag once rotated.
type Audit struct {
	mu     sync.Mutex
	dir    string
	f      *os.File
	size   int64
	seq    int64
	prev   string
	now    func() time.Time
	recent []Event // newest last, serves followers without disk access
}

const auditMaxSize = 64 << 20

func NewAudit(dir string, now func() time.Time) (*Audit, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a := &Audit{dir: dir, now: now, prev: strings.Repeat("0", 64)}
	files := a.files()
	if len(files) > 0 {
		last := files[len(files)-1]
		torn := false
		err := eachEvent(last, func(e Event) bool { a.seq, a.prev = e.Seq, e.Hash; return true })
		if err != nil {
			torn = true
		}
		if err := a.openFile(last); err != nil {
			return nil, err
		}
		if torn { // power loss in the middle of a line: start a fresh one
			a.f.WriteString("\n")
		}
	}
	return a, nil
}

func (a *Audit) files() []string {
	f, _ := filepath.Glob(filepath.Join(a.dir, "audit-*.log"))
	sort.Strings(f)
	return f
}

func (a *Audit) openFile(p string) error {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	setFlag(int(f.Fd()), flagAppend, true) // unsupported on some test filesystems
	st, _ := f.Stat()
	a.f, a.size = f, st.Size()
	return nil
}

func hashEvent(e Event) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func normalize(e Event) Event {
	// One JSON round trip so that the hash matches what a reader decodes.
	b, _ := json.Marshal(e)
	var n Event
	json.Unmarshal(b, &n)
	return n
}

func (a *Audit) Append(e Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil || a.size > auditMaxSize {
		if a.f != nil {
			setFlag(int(a.f.Fd()), flagImmutable, true)
			a.f.Close()
		}
		if err := a.openFile(filepath.Join(a.dir, fmt.Sprintf("audit-%012d.log", a.seq+1))); err != nil {
			return err
		}
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	e.Seq, e.Prev, e.Time = a.seq+1, a.prev, a.now().UTC()
	e = normalize(e)
	e.Hash = hashEvent(e)
	b, _ := json.Marshal(e)
	n, err := a.f.Write(append(b, '\n'))
	a.size += int64(n)
	if err != nil {
		return err
	}
	if err := a.f.Sync(); err != nil {
		return err
	}
	a.seq, a.prev = e.Seq, e.Hash
	if a.recent = append(a.recent, e); len(a.recent) > 2000 {
		a.recent = append([]Event(nil), a.recent[1000:]...)
	}
	return nil
}

func eachEvent(path string, fn func(Event) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 1<<16)
	for {
		line, err := r.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			var e Event
			if jerr := json.Unmarshal(line, &e); jerr != nil {
				if err == io.EOF {
					return jerr
				}
				continue // torn line; Verify notices a gap in the chain if data is missing
			}
			if !fn(e) {
				return nil
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Read returns the newest matching events first.
func (a *Audit) Read(q AuditQuery) ([]Event, error) {
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 200
	}
	text := strings.ToLower(q.Text)
	out := []Event{}
	if q.After > 0 && q.Before == 0 && q.Severity == "" && text == "" {
		a.mu.Lock()
		r, cached := a.recent, q.After >= a.seq
		if len(a.recent) > 0 && a.recent[0].Seq <= q.After+1 {
			cached = true
		}
		a.mu.Unlock()
		if cached {
			for i := len(r) - 1; i >= 0 && r[i].Seq > q.After && len(out) < q.Limit; i-- {
				out = append(out, r[i])
			}
			return out, nil
		}
	}
	files := a.files()
	for i := len(files) - 1; i >= 0 && len(out) < q.Limit; i-- {
		var part []Event
		if err := eachEvent(files[i], func(e Event) bool {
			if q.Before > 0 && e.Seq >= q.Before {
				return false
			}
			if e.Seq <= q.After || (q.Severity != "" && e.Severity != q.Severity) {
				return true
			}
			if text != "" && !strings.Contains(strings.ToLower(e.Msg+" "+e.Kind+" "+e.Actor+" "+e.Source), text) {
				return true
			}
			part = append(part, e)
			if len(part) > q.Limit {
				part = part[1:]
			}
			return true
		}); err != nil && i != len(files)-1 {
			return nil, err
		}
		for j := len(part) - 1; j >= 0 && len(out) < q.Limit; j-- {
			out = append(out, part[j])
		}
		if len(part) > 0 && part[0].Seq <= q.After+1 {
			break
		}
	}
	return out, nil
}

// Verify walks the complete chain.
func (a *Audit) Verify() AuditVerifyResp {
	a.mu.Lock()
	files, last := a.files(), a.seq
	a.mu.Unlock()
	prev, seq := strings.Repeat("0", 64), int64(0)
	res := AuditVerifyResp{OK: true}
	for _, f := range files {
		err := eachEvent(f, func(e Event) bool {
			if e.Seq > last {
				return false
			}
			if e.Seq != seq+1 || e.Prev != prev || hashEvent(e) != e.Hash {
				res.OK, res.Error = false, fmt.Sprintf("Kette bei Eintrag %d unterbrochen", seq+1)
				return false
			}
			seq, prev = e.Seq, e.Hash
			res.Records++
			return true
		})
		if err != nil && res.OK {
			res.OK, res.Error = false, err.Error()
		}
		if !res.OK {
			return res
		}
	}
	if seq != last {
		res.OK, res.Error = false, "Einträge am Ende fehlen"
	}
	return res
}

// AccessLog stores the high-volume data-plane log on the pool, one file per day.
type AccessLog struct {
	mu   sync.Mutex
	dir  string
	now  func() time.Time
	day  string
	f    *os.File
	prev string
	keep int // days
}

// Append writes a batch of lines followed by a chain record over the batch.
func (l *AccessLog) Append(lines []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	day := l.now().UTC().Format("20060102")
	if l.f == nil || day != l.day {
		if l.f != nil {
			setFlag(int(l.f.Fd()), flagImmutable, true)
			l.f.Close()
		}
		if err := os.MkdirAll(l.dir, 0o700); err != nil {
			return err
		}
		p := filepath.Join(l.dir, "access-"+day+".log")
		l.prev = lastChain(p)
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		setFlag(int(f.Fd()), flagAppend, true)
		l.f, l.day = f, day
		l.expire()
	}
	h := sha256.New()
	io.WriteString(h, l.prev+"\n")
	var sb strings.Builder
	for _, s := range lines {
		s = strings.ReplaceAll(s, "\n", " ") + "\n"
		io.WriteString(h, s)
		sb.WriteString(s)
	}
	l.prev = hex.EncodeToString(h.Sum(nil))
	sb.WriteString("#chain " + l.prev + "\n")
	_, err := l.f.WriteString(sb.String())
	return err
}

func lastChain(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Seek(-(1 << 20), io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	i := strings.LastIndex(string(b), "#chain ")
	if i < 0 || len(b) < i+7+64 {
		return ""
	}
	return string(b[i+7 : i+7+64])
}

func (l *AccessLog) expire() {
	files, _ := filepath.Glob(filepath.Join(l.dir, "access-*.log"))
	limit := "access-" + l.now().UTC().AddDate(0, 0, -l.keep).Format("20060102") + ".log"
	for _, p := range files {
		if filepath.Base(p) >= limit {
			continue
		}
		if f, err := os.Open(p); err == nil {
			setFlag(int(f.Fd()), flagImmutable|flagAppend, false)
			f.Close()
			os.Remove(p)
		}
	}
}

// Tail returns the last n access lines, newest first.
func (l *AccessLog) Tail(n int, text string) []string {
	l.mu.Lock()
	files, _ := filepath.Glob(filepath.Join(l.dir, "access-*.log"))
	l.mu.Unlock()
	sort.Strings(files)
	out := []string{}
	text = strings.ToLower(text)
	for i := len(files) - 1; i >= 0 && len(out) < n; i-- {
		f, err := os.Open(files[i])
		if err != nil {
			continue
		}
		if st, err := f.Stat(); err == nil && st.Size() > 32<<20 {
			f.Seek(-(32 << 20), io.SeekEnd)
		}
		b, _ := io.ReadAll(f)
		f.Close()
		ls := strings.Split(string(b), "\n")
		for j := len(ls) - 1; j >= 0 && len(out) < n; j-- {
			if ls[j] == "" || strings.HasPrefix(ls[j], "#chain") || (text != "" && !strings.Contains(strings.ToLower(ls[j]), text)) {
				continue
			}
			out = append(out, ls[j])
		}
	}
	return out
}
