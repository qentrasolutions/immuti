// Package guard implements the small privileged process that owns every
// irreversible operation of the appliance. The network-facing process (immutid)
// runs unprivileged and can only ask the guard; the guard re-checks retention
// against its own trusted clock and its own on-disk records on every request.
package guard

import (
	"fmt"
	"time"
)

// Error is a typed error that survives the RPC boundary.
type Error struct {
	Code string `json:"code"`
	Msg  string `json:"msg"`
}

func (e *Error) Error() string { return e.Msg }

const (
	CodeLocked   = "locked"
	CodeNotFound = "not_found"
	CodeInvalid  = "invalid"
	CodeExists   = "exists"
	CodeState    = "bad_state"
	CodeInternal = "internal"
)

func errf(code, f string, a ...any) *Error { return &Error{code, fmt.Sprintf(f, a...)} }

// IsCode reports whether err is a guard error with the given code.
func IsCode(err error, code string) bool {
	e, ok := err.(*Error)
	return ok && e.Code == code
}

const (
	ModeCompliance = "COMPLIANCE"
	ModeGovernance = "GOVERNANCE"
)

// Retention is the WORM record of one file.
type Retention struct {
	Mode  string    `json:"mode,omitempty"`
	Until time.Time `json:"until,omitzero"`
	Hold  bool      `json:"hold,omitempty"`
}

type SealReq struct {
	Paths     []string  `json:"paths"` // relative to the S3 root
	Retention Retention `json:"retention"`
}

type RemoveReq struct {
	Paths []string `json:"paths"`
	Actor string   `json:"actor"`
}

type HoldReq struct {
	Paths []string `json:"paths"`
	Hold  bool     `json:"hold"`
}

type InspectResp struct {
	Retentions []Retention `json:"retentions"`
}

type NameReq struct {
	Name  string `json:"name"`
	Quota int64  `json:"quota,omitempty"`
	Actor string `json:"actor,omitempty"`
}

type Usage struct {
	Used      int64 `json:"used"`
	Available int64 `json:"available"`
	Quota     int64 `json:"quota"`
}

type ClockStatus struct {
	Trusted    time.Time `json:"trusted"`
	Wall       time.Time `json:"wall"`
	Synced     bool      `json:"synced"`   // chrony has an NTS-authenticated source
	Anchored   bool      `json:"anchored"` // trusted clock was confirmed by NTS since boot
	Violations int       `json:"violations"`
	LastEvent  string    `json:"last_event,omitempty"`
}

type Vdev struct {
	Name  string `json:"name"`
	Path  string `json:"path,omitempty"`
	Role  string `json:"role"` // data, logs, cache, spares, special
	Group string `json:"group,omitempty"`
	State string `json:"state"`
	Read  int64  `json:"read"`
	Write int64  `json:"write"`
	Cksum int64  `json:"cksum"`
	Note  string `json:"note,omitempty"`
	Leaf  bool   `json:"leaf"`
	Depth int    `json:"depth"`
}

type PoolStatus struct {
	Exists    bool      `json:"exists"`
	State     string    `json:"state"`
	StatusMsg string    `json:"status_msg,omitempty"`
	Scan      string    `json:"scan,omitempty"`
	Errors    string    `json:"errors,omitempty"`
	Size      int64     `json:"size"`
	Used      int64     `json:"used"`
	Available int64     `json:"available"`
	Vdevs     []Vdev    `json:"vdevs"`
	Encrypted bool      `json:"encrypted"`
	CheckedAt time.Time `json:"checked_at"`
}

type Disk struct {
	ID     string `json:"id"` // stable /dev/disk/by-* path
	Dev    string `json:"dev"`
	Size   int64  `json:"size"`
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Rota   bool   `json:"rota"`
	Tran   string `json:"tran"`
	InUse  string `json:"in_use,omitempty"` // "system", "pool", "partitioned" or empty
	Smart  *Smart `json:"smart,omitempty"`
}

type Smart struct {
	Available   bool   `json:"available"`
	Passed      bool   `json:"passed"`
	Temperature int    `json:"temperature"`
	PowerOnH    int    `json:"power_on_hours"`
	Reallocated int64  `json:"reallocated"`
	Pending     int64  `json:"pending"`
	WearPct     int    `json:"wear_pct"`
	Error       string `json:"error,omitempty"`
}

type PoolSpec struct {
	Level   string   `json:"level"` // mirror, raidz2, raidz3
	Data    []string `json:"data"`
	Spares  []string `json:"spares"`
	Slog    []string `json:"slog"`
	Cache   []string `json:"cache"`
	Special []string `json:"special"`
	Actor   string   `json:"actor"`
}

type PoolCreateResp struct {
	RecoveryKey string `json:"recovery_key"`
}

type ReplaceReq struct {
	Old   string `json:"old"`
	New   string `json:"new"`
	Actor string `json:"actor"`
}

// Share is an SMB share backed by its own dataset.
type Share struct {
	Name          string    `json:"name"`
	Profile       string    `json:"profile"` // wsb, generic
	User          string    `json:"user"`
	UID           int       `json:"uid"`
	RetentionDays int       `json:"retention_days"`
	IdleMinutes   int       `json:"idle_minutes"`
	DailyAt       string    `json:"daily_at,omitempty"` // "HH:MM" UTC, additional fixed snapshot
	Quota         int64     `json:"quota"`
	HostsAllow    []string  `json:"hosts_allow,omitempty"`
	Honeypot      bool      `json:"honeypot,omitempty"`
	Disabled      bool      `json:"disabled,omitempty"`
	Created       time.Time `json:"created"`

	// live state, filled by ShareList
	Used         int64     `json:"used"`
	Pending      bool      `json:"pending"` // unsnapshotted changes exist
	OpenFiles    int       `json:"open_files"`
	Snapshots    int       `json:"snapshots"`
	LastSnapshot time.Time `json:"last_snapshot,omitzero"`
}

type ShareReq struct {
	Share    Share  `json:"share"`
	Password string `json:"password,omitempty"`
	Actor    string `json:"actor"`
}

type Snapshot struct {
	Share       string    `json:"share"`
	Name        string    `json:"name"`
	Created     time.Time `json:"created"`
	RetainUntil time.Time `json:"retain_until"`
	Used        int64     `json:"used"`
	Refer       int64     `json:"refer"`
	Locked      bool      `json:"locked"`
}

type SnapReq struct {
	Share string    `json:"share"`
	Name  string    `json:"name"`
	Until time.Time `json:"until,omitzero"`
	Actor string    `json:"actor"`
}

type Recovery struct {
	Name     string    `json:"name"`
	Share    string    `json:"share"`
	Snapshot string    `json:"snapshot"`
	User     string    `json:"user"`
	UID      int       `json:"uid"`
	FileUser string    `json:"file_user"` // account that owns the files in the snapshot
	Writable bool      `json:"writable"`
	Created  time.Time `json:"created"`
}

type RecoveryReq struct {
	Share    string `json:"share"`
	Snapshot string `json:"snapshot"`
	Writable bool   `json:"writable"`
	Actor    string `json:"actor"`
}

type RecoveryResp struct {
	Recovery
	Password string `json:"password"`
}

// Event is one record of the tamper-evident audit log.
type Event struct {
	Seq      int64          `json:"seq"`
	Time     time.Time      `json:"time"`
	Severity string         `json:"severity"` // info, warning, critical
	Kind     string         `json:"kind"`
	Actor    string         `json:"actor,omitempty"`
	Source   string         `json:"source,omitempty"`
	Msg      string         `json:"msg"`
	Data     map[string]any `json:"data,omitempty"`
	Prev     string         `json:"prev"`
	Hash     string         `json:"hash"`
}

type AuditQuery struct {
	Limit    int    `json:"limit"`
	Before   int64  `json:"before"`
	After    int64  `json:"after"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
}

type AuditVerifyResp struct {
	OK      bool   `json:"ok"`
	Records int64  `json:"records"`
	Error   string `json:"error,omitempty"`
}

type NetConfig struct {
	Hostname string   `json:"hostname"`
	DNS      []string `json:"dns"`
	Links    []Link   `json:"links"`
}

// Link is one logical interface; more than one member makes it a bond.
type Link struct {
	Role     string   `json:"role"` // all, data, management
	Members  []string `json:"members"`
	BondMode string   `json:"bond_mode,omitempty"` // 802.3ad, active-backup
	DHCP     bool     `json:"dhcp"`
	Address  string   `json:"address,omitempty"` // CIDR
	Gateway  string   `json:"gateway,omitempty"`
	MTU      int      `json:"mtu,omitempty"`
}

type NetStatus struct {
	Config     NetConfig `json:"config"`
	Interfaces []Iface   `json:"interfaces"`
}

type Iface struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac"`
	Up    bool     `json:"up"`
	Speed int      `json:"speed"`
	Addrs []string `json:"addrs"`
}

type UpdateStatus struct {
	Running   string `json:"running"`
	Slot      string `json:"slot"`
	OtherSlot string `json:"other_version,omitempty"`
	Pending   bool   `json:"pending"`
	Supported bool   `json:"supported"`
	Message   string `json:"message,omitempty"`
}

type SystemStatus struct {
	Version  string       `json:"version"`
	Hostname string       `json:"hostname"`
	Pool     PoolStatus   `json:"pool"`
	Clock    ClockStatus  `json:"clock"`
	Update   UpdateStatus `json:"update"`
	Dev      bool         `json:"dev"`
	Uptime   int64        `json:"uptime"`
	Notice   string       `json:"notice,omitempty"` // marks builds that are not for production
	WORM     bool         `json:"worm"`             // the self-test passed on the open pool
}
