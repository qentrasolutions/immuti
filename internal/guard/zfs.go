package guard

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	poolName    = "immuti"
	propRetain  = "immuti:retain-until"
	propClone   = "immuti:recovery"
	holdTag     = "immuti"
	runKeyFile  = "/run/immuti/pool.key"
	zfsTimeout  = 2 * time.Minute
	longTimeout = 30 * time.Minute
)

// zfsStorage drives ZFS through its command line tools. Names are validated
// before they reach a command, and no shell is involved.
type zfsStorage struct {
	mount string // mountpoint of the pool, /immuti
	state string // guard state directory
	now   func() time.Time
}

func statfs(p string) (size, free int64) {
	var st unix.Statfs_t
	if unix.Statfs(p, &st) != nil {
		return 0, 0
	}
	return int64(st.Blocks) * st.Bsize, int64(st.Bavail) * st.Bsize
}

func zfs(args ...string) (string, error)   { return run(zfsTimeout, "zfs", args...) }
func zpool(args ...string) (string, error) { return run(longTimeout, "zpool", args...) }
func ds(kind, name string) string          { return poolName + "/" + kind + "/" + name }

func (z *zfsStorage) keyFile() string { return filepath.Join(z.state, "pool.cred") }

// saveKey stores the pool key for unattended starts. With a TPM2 it is sealed to
// this machine, so stolen disks are unreadable. Without one it is a root-only
// file on the system disk; then only the data disks alone are protected.
//
// The host key of systemd-creds is not used: it depends on the machine ID and
// systemd deletes it when that changes.
func (z *zfsStorage) saveKey(key string) error {
	out := key
	if _, err := os.Stat("/dev/tpmrm0"); err == nil {
		if out, err = runIn(time.Minute, key, "systemd-creds", "encrypt", "--name=pool", "--with-key=tpm2", "-", "-"); err != nil {
			return err
		}
	}
	return atomicWrite(z.keyFile(), []byte(out), 0o600)
}

func (z *zfsStorage) loadKey() (string, error) {
	b, err := os.ReadFile(z.keyFile())
	if err != nil {
		return "", err
	}
	if k := strings.TrimSpace(string(b)); poolKeyRe.MatchString(k) {
		return k, nil
	}
	out, err := runIn(time.Minute, string(b), "systemd-creds", "decrypt", "--name=pool", "-", "-")
	return strings.TrimSpace(out), err
}

var poolKeyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (z *zfsStorage) withKey(key string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(runKeyFile), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(runKeyFile, []byte(key), 0o600); err != nil {
		return err
	}
	defer os.Remove(runKeyFile)
	return fn()
}

func (z *zfsStorage) imported() bool {
	_, err := run(zfsTimeout, "zpool", "list", "-H", "-o", "name", poolName)
	return err == nil
}

func (z *zfsStorage) Open() error {
	if !z.imported() {
		if _, err := os.Stat(z.keyFile()); os.IsNotExist(err) {
			return nil // not set up yet
		}
		if _, err := zpool("import", "-f", "-N", "-d", "/dev/disk/by-id", "-d", "/dev/disk/by-path", poolName); err != nil {
			return err
		}
	}
	key, err := z.loadKey()
	if err != nil {
		return err
	}
	return z.unlock(key)
}

func (z *zfsStorage) unlock(key string) error {
	st, err := zfs("get", "-H", "-o", "value", "keystatus", poolName)
	if err != nil {
		return err
	}
	if strings.TrimSpace(st) != "available" {
		if err := z.withKey(key, func() error { _, err := zfs("load-key", poolName); return err }); err != nil {
			return err
		}
	}
	return z.mountAll()
}

func (z *zfsStorage) mountAll() error {
	if _, err := run(longTimeout, "zfs", "mount", "-a"); err != nil {
		return err
	}
	// A snapshot retains its data only while the hold exists; repair holds that
	// are missing because of a crash between snapshot and hold.
	out, err := zfs("list", "-H", "-t", "snapshot", "-o", "name,userrefs", "-r", poolName+"/"+kindSMB)
	if err != nil {
		return err
	}
	for _, l := range lines(out) {
		if f := strings.Split(l, "\t"); len(f) == 2 && f[1] == "0" {
			zfs("hold", holdTag, f[0])
		}
	}
	return nil
}

func checkDisks(lists ...[]string) error {
	seen := map[string]bool{}
	for _, l := range lists {
		for _, d := range l {
			if !diskRe.MatchString(d) {
				return errf(CodeInvalid, "ungültiger Datenträger %q", d)
			}
			real, err := filepath.EvalSymlinks(d)
			if err != nil {
				return errf(CodeNotFound, "Datenträger %s nicht gefunden", d)
			}
			if seen[real] {
				return errf(CodeInvalid, "Datenträger %s mehrfach angegeben", d)
			}
			seen[real] = true
		}
	}
	return nil
}

func poolArgs(s PoolSpec) ([]string, error) {
	min := map[string]int{"mirror": 2, "raidz2": 4, "raidz3": 5}[s.Level]
	if min == 0 {
		return nil, errf(CodeInvalid, "RAID-Level muss mirror, raidz2 oder raidz3 sein")
	}
	if len(s.Data) < min {
		return nil, errf(CodeInvalid, "%s benötigt mindestens %d Datenträger", s.Level, min)
	}
	if len(s.Slog) > 2 || len(s.Special) == 1 {
		return nil, errf(CodeInvalid, "SLOG erlaubt höchstens 2 Geräte, Metadaten-Geräte müssen gespiegelt sein")
	}
	var v []string
	switch {
	case s.Level == "mirror":
		// Two-way mirrors, striped; an odd disk joins the last mirror.
		for i := 0; i < len(s.Data); i += 2 {
			if len(s.Data)-i == 3 {
				v = append(append(v, "mirror"), s.Data[i:]...)
				break
			}
			v = append(v, "mirror", s.Data[i], s.Data[i+1])
		}
	default:
		// Keep vdevs at 12 disks or fewer; wider ones resilver too slowly.
		groups := (len(s.Data) + 11) / 12
		if len(s.Data)%groups != 0 {
			return nil, errf(CodeInvalid, "Bei mehr als 12 Datenträgern muss die Anzahl durch %d teilbar sein", groups)
		}
		n := len(s.Data) / groups
		for g := 0; g < groups; g++ {
			v = append(append(v, s.Level), s.Data[g*n:(g+1)*n]...)
		}
	}
	if len(s.Special) > 0 {
		v = append(append(v, "special", "mirror"), s.Special...)
	}
	if len(s.Slog) == 1 {
		v = append(v, "log", s.Slog[0])
	} else if len(s.Slog) == 2 {
		v = append(v, "log", "mirror", s.Slog[0], s.Slog[1])
	}
	if len(s.Cache) > 0 {
		v = append(append(v, "cache"), s.Cache...)
	}
	if len(s.Spares) > 0 {
		v = append(append(v, "spare"), s.Spares...)
	}
	return v, nil
}

func (z *zfsStorage) Create(s PoolSpec) (string, error) {
	if z.imported() {
		return "", errf(CodeExists, "Es existiert bereits ein Speicherpool")
	}
	vdevs, err := poolArgs(s)
	if err != nil {
		return "", err
	}
	if err := checkDisks(s.Data, s.Spares, s.Slog, s.Cache, s.Special); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := hex.EncodeToString(raw)
	// Without -f: disks that hold a foreign or existing pool are refused.
	args := []string{"create", "-o", "ashift=12", "-o", "autoreplace=on", "-o", "autotrim=on", "-o", "cachefile=none",
		"-O", "encryption=aes-256-gcm", "-O", "keyformat=hex", "-O", "keylocation=file://" + runKeyFile,
		"-O", "compression=lz4", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl", "-O", "dnodesize=auto",
		"-O", "setuid=off", "-O", "exec=off", "-O", "devices=off", "-O", "checksum=sha256",
		"-O", "mountpoint=" + z.mount, poolName}
	if err := z.withKey(key, func() error { _, err := zpool(append(args, vdevs...)...); return err }); err != nil {
		return "", err
	}
	if err := z.saveKey(key); err != nil {
		zpool("destroy", poolName) // new and empty, nothing can be lost
		return "", err
	}
	for _, a := range [][]string{
		{"create", "-o", "recordsize=1M", poolName + "/" + kindS3},
		{"create", "-o", "recordsize=128K", "-o", "snapdir=hidden", poolName + "/" + kindSMB},
		{"create", poolName + "/" + kindRecovery},
		{"create", "-o", "recordsize=16K", poolName + "/" + kindSystem},
	} {
		if _, err := zfs(a...); err != nil {
			return "", err
		}
	}
	return key, nil
}

func (z *zfsStorage) Import(key string) error {
	if len(key) != 64 {
		return errf(CodeInvalid, "Der Wiederherstellungsschlüssel hat 64 Hex-Zeichen")
	}
	if _, err := hex.DecodeString(key); err != nil {
		return errf(CodeInvalid, "Der Wiederherstellungsschlüssel hat 64 Hex-Zeichen")
	}
	if !z.imported() {
		if _, err := zpool("import", "-f", "-N", "-o", "cachefile=none", "-d", "/dev/disk/by-id", "-d", "/dev/disk/by-path", poolName); err != nil {
			return err
		}
	}
	if st, err := zfs("get", "-H", "-o", "value", "keystatus", poolName); err == nil && strings.TrimSpace(st) == "unavailable" {
		if z.withKey(key, func() error { _, err := zfs("load-key", "-n", poolName); return err }) != nil {
			return errf(CodeInvalid, "Dieser Wiederherstellungsschlüssel gehört nicht zu diesem Pool")
		}
	}
	if err := z.unlock(key); err != nil {
		return err
	}
	return z.saveKey(key)
}

func (z *zfsStorage) Replace(old, new string) error {
	if err := checkDisks([]string{new}); err != nil {
		return err
	}
	// "old" is a vdev name taken from the pool, which may be a bare GUID when the
	// disk is gone; accept only names that the pool really contains.
	for _, v := range z.Status().Vdevs {
		if v.Leaf && (v.Name == old || v.Path == old) && v.Role != "spares" {
			_, err := zpool("replace", poolName, v.Name, new)
			return err
		}
	}
	return errf(CodeNotFound, "Datenträger %s gehört nicht zum Pool", old)
}

func (z *zfsStorage) AddSpare(d string) error {
	if err := checkDisks([]string{d}); err != nil {
		return err
	}
	_, err := zpool("add", poolName, "spare", d)
	return err
}

func (z *zfsStorage) Scrub() error { _, err := zpool("scrub", poolName); return err }

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func (z *zfsStorage) Status() PoolStatus {
	st := PoolStatus{Vdevs: []Vdev{}, CheckedAt: time.Now()}
	out, err := run(15*time.Second, "zpool", "status", "-P", "-p", poolName)
	if err != nil {
		st.State = "NONE"
		if _, kerr := os.Stat(z.keyFile()); kerr == nil {
			st.State, st.StatusMsg, st.Exists = "UNAVAIL", "Der Speicherpool ist eingerichtet, aber nicht erreichbar", true
		}
		return st
	}
	st = parseStatus(out)
	st.CheckedAt = time.Now()
	st.Exists = true
	if v, err := zfs("get", "-H", "-p", "-o", "property,value", "used,available,encryption", poolName); err == nil {
		for _, l := range lines(v) {
			f := strings.Split(l, "\t")
			switch f[0] {
			case "used":
				st.Used, _ = strconv.ParseInt(f[1], 10, 64)
			case "available":
				st.Available, _ = strconv.ParseInt(f[1], 10, 64)
			case "encryption":
				st.Encrypted = f[1] != "off"
			}
		}
		st.Size = st.Used + st.Available
	}
	return st
}

var groupRe = regexp.MustCompile(`^(mirror|raidz[123]?|spare|replacing|draid[^-]*)-\d+$`)

var sectionRe = regexp.MustCompile(`^ {0,2}(pool|state|status|action|scan|see|config|remove|checkpoint):(.*)$`)

// parseStatus reads "zpool status -P -p" (ZFS 2.2 has no JSON output).
func parseStatus(out string) PoolStatus {
	st := PoolStatus{Vdevs: []Vdev{}}
	section, role, group := "", "data", ""
	for _, l := range strings.Split(out, "\n") {
		t := strings.TrimSpace(l)
		if m := sectionRe.FindStringSubmatch(l); m != nil {
			section, t = m[1], strings.TrimSpace(m[2])
			switch section {
			case "state":
				st.State = t
			case "status":
				st.StatusMsg = t
			case "scan":
				st.Scan = t
			}
			continue
		}
		if strings.HasPrefix(l, "errors: ") {
			st.Errors = strings.TrimPrefix(l, "errors: ")
			section = ""
			continue
		}
		if t == "" {
			continue
		}
		if section == "status" || section == "scan" {
			if section == "status" {
				st.StatusMsg += " " + t
			} else {
				st.Scan += "; " + t
			}
			continue
		}
		if section != "config" || strings.HasPrefix(t, "NAME ") {
			continue
		}
		depth := (len(l) - len(strings.TrimLeft(l, " \t")) - 1) / 2
		f := strings.Fields(t)
		if len(f) == 1 {
			switch f[0] {
			case "logs", "cache", "spares", "special", "dedup":
				role, group = f[0], ""
			}
			continue
		}
		if f[0] == poolName && depth == 0 {
			continue
		}
		v := Vdev{Name: f[0], Role: role, State: f[1], Depth: depth}
		if strings.HasPrefix(f[0], "/") {
			v.Path = f[0]
		}
		rest := f[2:]
		if len(rest) >= 3 {
			v.Read, _ = strconv.ParseInt(rest[0], 10, 64)
			v.Write, _ = strconv.ParseInt(rest[1], 10, 64)
			v.Cksum, _ = strconv.ParseInt(rest[2], 10, 64)
			rest = rest[3:]
		}
		v.Note = strings.Join(rest, " ")
		// The group is the outermost one; "spare-1" and "replacing-2" are inside it.
		if depth <= 1 {
			group = ""
		}
		if !groupRe.MatchString(v.Name) {
			v.Leaf, v.Group = true, group
		} else if depth <= 1 {
			group = v.Name
		}
		st.Vdevs = append(st.Vdevs, v)
	}
	return st
}

func quotaArg(q int64) string {
	if q <= 0 {
		return "quota=none"
	}
	return "quota=" + strconv.FormatInt(q, 10)
}

func (z *zfsStorage) CreateDataset(kind, name string, quota int64) error {
	if !ValidName(name) {
		return errf(CodeInvalid, "ungültiger Name")
	}
	_, err := zfs("create", "-o", quotaArg(quota), ds(kind, name))
	if err != nil && strings.Contains(err.Error(), "already exists") {
		return errf(CodeExists, "%s existiert bereits", name)
	}
	return err
}

func (z *zfsStorage) SetQuota(kind, name string, q int64) error {
	if !ValidName(name) {
		return errf(CodeInvalid, "ungültiger Name")
	}
	_, err := zfs("set", quotaArg(q), ds(kind, name))
	return err
}

func (z *zfsStorage) DestroyDataset(kind, name string) error {
	if !ValidName(name) || (kind != kindS3 && kind != kindSMB) {
		return errf(CodeInvalid, "ungültiger Name")
	}
	// Without -r: ZFS itself refuses while snapshots exist.
	_, err := zfs("destroy", ds(kind, name))
	return err
}

func (z *zfsStorage) Usage(kind, name string) (Usage, error) {
	var u Usage
	if !ValidName(name) {
		return u, errf(CodeInvalid, "ungültiger Name")
	}
	out, err := zfs("get", "-H", "-p", "-o", "value", "used,available,quota", ds(kind, name))
	if err != nil {
		return u, err
	}
	if f := lines(out); len(f) == 3 {
		u.Used, _ = strconv.ParseInt(f[0], 10, 64)
		u.Available, _ = strconv.ParseInt(f[1], 10, 64)
		u.Quota, _ = strconv.ParseInt(f[2], 10, 64)
	}
	return u, nil
}

func (z *zfsStorage) List(kind string) ([]string, error) {
	out, err := zfs("list", "-H", "-o", "name", "-d", "1", poolName+"/"+kind)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, l := range lines(out)[1:] {
		names = append(names, filepath.Base(l))
	}
	return names, nil
}

func snapName(share, name string) (string, error) {
	if !ValidName(share) || !snapRe.MatchString(name) {
		return "", errf(CodeInvalid, "ungültiger Snapshot-Name")
	}
	return ds(kindSMB, share) + "@" + name, nil
}

func (z *zfsStorage) Snapshot(share, name string, until time.Time) error {
	s, err := snapName(share, name)
	if err != nil {
		return err
	}
	// The retention is part of the snapshot from its first moment.
	if _, err := zfs("snapshot", "-o", propRetain+"="+strconv.FormatInt(until.Unix(), 10), s); err != nil {
		return err
	}
	_, err = zfs("hold", holdTag, s)
	return err
}

func (z *zfsStorage) Snapshots(share string) ([]Snapshot, error) {
	if !ValidName(share) {
		return nil, errf(CodeInvalid, "ungültiger Name")
	}
	out, err := zfs("list", "-H", "-p", "-t", "snapshot", "-o", "name,creation,used,refer,"+propRetain, "-s", "createtxg", "-d", "1", ds(kindSMB, share))
	if err != nil {
		return nil, err
	}
	snaps := []Snapshot{}
	for _, l := range lines(out) {
		f := strings.Split(l, "\t")
		if len(f) != 5 {
			continue
		}
		s := Snapshot{Share: share, Name: f[0][strings.IndexByte(f[0], '@')+1:], Locked: true}
		c, _ := strconv.ParseInt(f[1], 10, 64)
		s.Created = time.Unix(c, 0).UTC()
		s.Used, _ = strconv.ParseInt(f[2], 10, 64)
		s.Refer, _ = strconv.ParseInt(f[3], 10, 64)
		// A missing or unreadable value keeps the snapshot locked.
		if u, err := strconv.ParseInt(f[4], 10, 64); err == nil {
			s.RetainUntil = time.Unix(u, 0).UTC()
			s.Locked = s.RetainUntil.After(z.now())
		}
		snaps = append(snaps, s)
	}
	return snaps, nil
}

func (z *zfsStorage) SetRetainUntil(share, name string, until time.Time) error {
	s, err := snapName(share, name)
	if err != nil {
		return err
	}
	_, err = zfs("set", propRetain+"="+strconv.FormatInt(until.Unix(), 10), s)
	return err
}

func (z *zfsStorage) DestroySnapshot(share, name string) error {
	s, err := snapName(share, name)
	if err != nil {
		return err
	}
	if c, err := zfs("get", "-H", "-o", "value", "clones", s); err == nil {
		if c = strings.TrimSpace(c); c != "" && c != "-" {
			return errf(CodeState, "Snapshot wird von einer Recovery-Freigabe verwendet")
		}
	}
	if _, err := zfs("release", holdTag, s); err != nil && !strings.Contains(err.Error(), "no such tag") {
		return err
	}
	_, err = zfs("destroy", s)
	return err
}

func (z *zfsStorage) Dirty(share string) (string, bool, error) {
	if !ValidName(share) {
		return "", false, errf(CodeInvalid, "ungültiger Name")
	}
	out, err := zfs("get", "-H", "-p", "-o", "value", "written,used,referenced", ds(kindSMB, share))
	if err != nil {
		return "", false, err
	}
	f := lines(out)
	return strings.Join(f, "/"), len(f) > 0 && f[0] != "0", nil
}

func (z *zfsStorage) Clone(share, snap, name string, writable bool) error {
	s, err := snapName(share, snap)
	if err != nil || !ValidName(name) {
		return errf(CodeInvalid, "ungültiger Name")
	}
	ro := "readonly=on"
	if writable {
		ro = "readonly=off"
	}
	_, err = zfs("clone", "-o", ro, "-o", propClone+"=1", s, ds(kindRecovery, name))
	return err
}

func (z *zfsStorage) DestroyClone(name string) error {
	if !ValidName(name) {
		return errf(CodeInvalid, "ungültiger Name")
	}
	d := ds(kindRecovery, name)
	v, err := zfs("get", "-H", "-o", "value", propClone, d)
	if err != nil {
		return err
	}
	if strings.TrimSpace(v) != "1" {
		return errf(CodeInvalid, "keine Recovery-Freigabe")
	}
	_, err = zfs("destroy", d)
	return err
}
