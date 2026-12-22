package app

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"immuti/internal/s3"
)

// Sample is one point of the dashboard history.
type Sample struct {
	T        int64   `json:"t"`
	DiskR    float64 `json:"disk_r"` // bytes per second
	DiskW    float64 `json:"disk_w"`
	LatR     float64 `json:"lat_r"` // milliseconds per request
	LatW     float64 `json:"lat_w"`
	NetIn    float64 `json:"net_in"`
	NetOut   float64 `json:"net_out"`
	S3In     float64 `json:"s3_in"`
	S3Out    float64 `json:"s3_out"`
	S3Req    float64 `json:"s3_req"`
	Load     float64 `json:"load"`
	MemUsed  int64   `json:"mem_used"`
	MemTotal int64   `json:"mem_total"`
}

type raw struct {
	at                             time.Time
	rs, ws, rb, wb, rt, wt, ni, no uint64
	in, out, req                   int64
}

type metrics struct {
	mu   sync.Mutex
	fine []Sample // 5 s, one hour
	long []Sample // 1 min, two days
	last raw
	acc  []Sample
}

func readRaw(st *s3.Store) raw {
	r := raw{at: time.Now()}
	b, _ := os.ReadFile("/proc/diskstats")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 14 {
			continue
		}
		// Whole physical disks only.
		if _, err := os.Stat("/sys/block/" + f[2] + "/device"); err != nil {
			continue
		}
		n := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
		r.rs += n(3)
		r.rb += n(5) * 512
		r.rt += n(6)
		r.ws += n(7)
		r.wb += n(9) * 512
		r.wt += n(10)
	}
	b, _ = os.ReadFile("/proc/net/dev")
	for _, l := range strings.Split(string(b), "\n") {
		n, rest, ok := strings.Cut(l, ":")
		n = strings.TrimSpace(n)
		f := strings.Fields(rest)
		if _, err := os.Stat("/sys/class/net/" + n + "/device"); !ok || err != nil || len(f) < 9 {
			continue
		}
		i, _ := strconv.ParseUint(f[0], 10, 64)
		o, _ := strconv.ParseUint(f[8], 10, 64)
		r.ni += i
		r.no += o
	}
	if st != nil {
		r.in, r.out, r.req = st.BytesIn.Load(), st.BytesOut.Load(), st.Requests.Load()
	}
	return r
}

func (m *metrics) sample(st *s3.Store) {
	r := readRaw(st)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.last
	m.last = r
	if p.at.IsZero() {
		return
	}
	dt := r.at.Sub(p.at).Seconds()
	rate := func(a, b uint64) float64 {
		if b < a {
			return 0 // a removed disk lowers the sum
		}
		return float64(b-a) / dt
	}
	lat := func(ta, tb, na, nb uint64) float64 {
		if nb <= na || tb < ta {
			return 0
		}
		return float64(tb-ta) / float64(nb-na)
	}
	s := Sample{T: r.at.Unix(), DiskR: rate(p.rb, r.rb), DiskW: rate(p.wb, r.wb), LatR: lat(p.rt, r.rt, p.rs, r.rs), LatW: lat(p.wt, r.wt, p.ws, r.ws),
		NetIn: rate(p.ni, r.ni), NetOut: rate(p.no, r.no)}
	if r.req >= p.req {
		s.S3In, s.S3Out, s.S3Req = float64(r.in-p.in)/dt, float64(r.out-p.out)/dt, float64(r.req-p.req)/dt
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		s.Load, _ = strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	}
	b, _ := os.ReadFile("/proc/meminfo")
	var avail int64
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			s.MemTotal = v << 10
		case "MemAvailable:":
			avail = v << 10
		}
	}
	s.MemUsed = s.MemTotal - avail
	if m.fine = append(m.fine, s); len(m.fine) > 720 {
		m.fine = append([]Sample(nil), m.fine[len(m.fine)-720:]...)
	}
	if m.acc = append(m.acc, s); len(m.acc) == 12 {
		a := s
		avg := func(g func(*Sample) *float64) {
			var x float64
			for i := range m.acc {
				x += *g(&m.acc[i])
			}
			*g(&a) = x / float64(len(m.acc))
		}
		for _, g := range []func(*Sample) *float64{
			func(s *Sample) *float64 { return &s.DiskR }, func(s *Sample) *float64 { return &s.DiskW },
			func(s *Sample) *float64 { return &s.LatR }, func(s *Sample) *float64 { return &s.LatW },
			func(s *Sample) *float64 { return &s.NetIn }, func(s *Sample) *float64 { return &s.NetOut },
			func(s *Sample) *float64 { return &s.S3In }, func(s *Sample) *float64 { return &s.S3Out },
			func(s *Sample) *float64 { return &s.S3Req },
		} {
			avg(g)
		}
		m.acc = nil
		if m.long = append(m.long, a); len(m.long) > 2880 {
			m.long = append([]Sample(nil), m.long[len(m.long)-2880:]...)
		}
	}
}

func (m *metrics) get(long bool) []Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.fine
	if long {
		src = m.long
	}
	return append([]Sample{}, src...)
}
