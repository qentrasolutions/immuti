package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type lsblkDev struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	Size     int64      `json:"size"`
	Model    string     `json:"model"`
	Serial   string     `json:"serial"`
	Rota     bool       `json:"rota"`
	Type     string     `json:"type"`
	Tran     string     `json:"tran"`
	Label    string     `json:"partlabel"`
	FSType   string     `json:"fstype"`
	RO       bool       `json:"ro"`
	Children []lsblkDev `json:"children"`
}

// stableIDs maps device nodes to their preferred persistent name.
func stableIDs() map[string]string {
	m := map[string]string{}
	rank := func(p string) int {
		b := filepath.Base(p)
		switch {
		case strings.HasPrefix(b, "wwn-"), strings.HasPrefix(b, "nvme-eui"):
			return 1
		case strings.Contains(p, "/by-id/"):
			return 0
		}
		return 2
	}
	for _, dir := range []string{"/dev/disk/by-id", "/dev/disk/by-path"} {
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			p := filepath.Join(dir, e.Name())
			if !diskRe.MatchString(p) {
				continue
			}
			dev, err := filepath.EvalSymlinks(p)
			if err != nil {
				continue
			}
			if old, ok := m[dev]; !ok || rank(p) < rank(old) || (rank(p) == rank(old) && len(p) < len(old)) {
				m[dev] = p
			}
		}
	}
	return m
}

type smartCache struct {
	mu sync.Mutex
	m  map[string]Smart
	at time.Time
}

func listDisks(pool PoolStatus, sc *smartCache) ([]Disk, error) {
	out, err := run(30*time.Second, "lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,MODEL,SERIAL,ROTA,TYPE,TRAN,PARTLABEL,FSTYPE,RO")
	if err != nil {
		return nil, err
	}
	var l struct {
		Blockdevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		return nil, err
	}
	ids := stableIDs()
	inPool := map[string]bool{}
	for _, v := range pool.Vdevs {
		if v.Path == "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(v.Path); err == nil {
			inPool[real] = true
		}
	}
	disks := []Disk{}
	for _, d := range l.Blockdevices {
		if d.Type != "disk" || d.Size == 0 || d.RO || strings.HasPrefix(d.Name, "zd") || strings.HasPrefix(d.Name, "zram") {
			continue
		}
		x := Disk{ID: ids[d.Path], Dev: d.Path, Size: d.Size, Model: strings.TrimSpace(d.Model), Serial: d.Serial, Rota: d.Rota, Tran: d.Tran}
		if inPool[d.Path] {
			x.InUse = "pool"
		}
		for _, c := range d.Children {
			switch {
			case inPool[c.Path]:
				x.InUse = "pool"
			case strings.HasPrefix(c.Label, "immuti-"):
				x.InUse = "system"
			case x.InUse == "":
				x.InUse = "partitioned"
			}
		}
		if x.InUse == "" && d.FSType != "" {
			x.InUse = "partitioned"
		}
		if s, ok := sc.get(d.Path); ok {
			x.Smart = &s
		}
		disks = append(disks, x)
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].Dev < disks[j].Dev })
	sc.refresh(disks)
	return disks, nil
}

func (c *smartCache) get(dev string) (Smart, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.m[dev]
	return s, ok
}

// refresh queries SMART in the background at most every ten minutes.
func (c *smartCache) refresh(disks []Disk) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) < 10*time.Minute && c.m != nil {
		return
	}
	c.at = time.Now()
	if c.m == nil {
		c.m = map[string]Smart{}
	}
	go func() {
		m := map[string]Smart{}
		for _, d := range disks {
			m[d.Dev] = readSmart(d.Dev)
		}
		c.mu.Lock()
		c.m = m
		c.mu.Unlock()
	}()
}

func readSmart(dev string) Smart {
	// smartctl reports findings through its exit status, so the output is
	// evaluated even when it "fails".
	out, _ := run(30*time.Second, "smartctl", "--json", "-H", "-A", "-n", "standby", dev)
	return parseSmart([]byte(out))
}

func parseSmart(b []byte) Smart {
	var r struct {
		Status *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temp struct {
			Current int `json:"current"`
		} `json:"temperature"`
		Power struct {
			Hours int `json:"hours"`
		} `json:"power_on_time"`
		ATA struct {
			Table []struct {
				ID  int `json:"id"`
				Raw struct {
					Value int64 `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		NVMe struct {
			Used  int   `json:"percentage_used"`
			Media int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
	}
	if json.Unmarshal(b, &r) != nil || r.Status == nil {
		return Smart{Error: "keine SMART-Daten"}
	}
	s := Smart{Available: true, Passed: r.Status.Passed, Temperature: r.Temp.Current, PowerOnH: r.Power.Hours,
		WearPct: r.NVMe.Used, Reallocated: r.NVMe.Media}
	for _, a := range r.ATA.Table {
		switch a.ID {
		case 5:
			s.Reallocated = a.Raw.Value
		case 197:
			s.Pending = a.Raw.Value
		}
	}
	return s
}
