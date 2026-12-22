package guard

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Update bundles are tar files with exactly these members in this order:
//
//	manifest.json      version, sizes and SHA-256 sums
//	manifest.sig       base64 Ed25519 signature over manifest.json
//	root.img           squashfs followed by its dm-verity tree
//	immuti-a.efi       unified kernel image for slot a; command line has the root hash
//	immuti-b.efi       the same for slot b
//
// The root image goes to the inactive slot. The new kernel image is placed on
// the ESP with a boot counter; systemd-boot falls back to the previous version
// if the new one does not reach a healthy state.
type Manifest struct {
	Version string `json:"version"`
	Files   map[string]struct {
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	Product string `json:"product"`
}

const (
	pubKeyFile = "/usr/share/immuti/update.pub"
	espDir     = "/efi"
	bootTries  = 3
)

var versionRe = regexp.MustCompile(`^\d{1,5}\.\d{1,5}\.\d{1,5}$`)

func parseVersion(v string) ([3]int, bool) {
	var r [3]int
	if !versionRe.MatchString(v) {
		return r, false
	}
	for i, p := range strings.Split(v, ".") {
		r[i], _ = strconv.Atoi(p)
	}
	return r, true
}

// CompareVersions returns <0, 0 or >0.
func CompareVersions(a, b string) int {
	x, okx := parseVersion(a)
	y, oky := parseVersion(b)
	if !okx || !oky {
		return strings.Compare(a, b)
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] - y[i]
		}
	}
	return 0
}

// VerifyManifest checks the signature before any field is used.
func VerifyManifest(raw, sig, pub []byte) (Manifest, error) {
	var m Manifest
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(pub)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return m, errf(CodeState, "Kein gültiger Update-Schlüssel im System")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, raw, s) {
		return m, errf(CodeInvalid, "Signatur des Updates ist ungültig")
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, errf(CodeInvalid, "Manifest nicht lesbar")
	}
	if _, ok := parseVersion(m.Version); !ok || m.Product != "immuti" {
		return m, errf(CodeInvalid, "Paket ist nicht für dieses Produkt")
	}
	return m, nil
}

type updater struct {
	version string
	pub     string
	esp     string
	slotDev func(slot string) string
}

func newUpdater(version string) *updater {
	return &updater{version: version, pub: pubKeyFile, esp: espDir,
		slotDev: func(s string) string { return "/dev/disk/by-partlabel/immuti-root-" + s }}
}

func (u *updater) slot() string {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "immuti.slot="); ok && (v == "a" || v == "b") {
			return v
		}
	}
	return ""
}

var ukiRe = regexp.MustCompile(`^immuti_(\d+\.\d+\.\d+)_([ab])(\+\d+(-\d+)?)?\.efi$`)

func (u *updater) images() (out []struct{ File, Version, Slot, Tries string }) {
	es, _ := os.ReadDir(filepath.Join(u.esp, "EFI/Linux"))
	for _, e := range es {
		if m := ukiRe.FindStringSubmatch(e.Name()); m != nil {
			out = append(out, struct{ File, Version, Slot, Tries string }{e.Name(), m[1], m[2], m[3]})
		}
	}
	return
}

func (u *updater) status() UpdateStatus {
	st := UpdateStatus{Running: u.version, Slot: u.slot()}
	st.Supported = st.Slot != ""
	for _, i := range u.images() {
		if i.Slot != st.Slot {
			st.OtherSlot = i.Version
			st.Pending = CompareVersions(i.Version, u.version) > 0 && !strings.HasPrefix(i.Tries, "+0")
			if strings.HasPrefix(i.Tries, "+0") {
				st.Message = "Version " + i.Version + " ist nicht gestartet, das System lief automatisch mit der vorherigen Version weiter"
			}
		}
	}
	return st
}

func readMember(t *tar.Reader, name string, max int64) ([]byte, error) {
	h, err := t.Next()
	if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Size > max {
		return nil, errf(CodeInvalid, "Update-Paket ist unvollständig (%s)", name)
	}
	return io.ReadAll(io.LimitReader(t, max))
}

func (u *updater) install(r io.Reader) (Manifest, error) {
	slot := u.slot()
	if slot == "" {
		return Manifest{}, errf(CodeState, "Updates sind nur auf der installierten Appliance möglich")
	}
	target := map[string]string{"a": "b", "b": "a"}[slot]
	pub, err := os.ReadFile(u.pub)
	if err != nil {
		return Manifest{}, err
	}
	t := tar.NewReader(r)
	raw, err := readMember(t, "manifest.json", 1<<16)
	if err != nil {
		return Manifest{}, err
	}
	sig, err := readMember(t, "manifest.sig", 1<<10)
	if err != nil {
		return Manifest{}, err
	}
	m, err := VerifyManifest(raw, sig, pub)
	if err != nil {
		return m, err
	}
	// A signed but older version could reintroduce fixed vulnerabilities.
	if CompareVersions(m.Version, u.version) <= 0 {
		return m, errf(CodeInvalid, "Version %s ist nicht neuer als %s", m.Version, u.version)
	}
	// From here the inactive slot is being overwritten; make it unbootable first.
	for _, i := range u.images() {
		if i.Slot == target {
			if err := os.Remove(filepath.Join(u.esp, "EFI/Linux", i.File)); err != nil {
				return m, err
			}
		}
	}
	dev, err := os.OpenFile(u.slotDev(target), os.O_WRONLY, 0)
	if err != nil {
		return m, err
	}
	defer dev.Close()
	if err := copyVerified(t, "root.img", dev, m); err != nil {
		return m, err
	}
	if err := dev.Sync(); err != nil {
		return m, err
	}
	// The kernel images for both slots are in the bundle because the slot name
	// is part of the signed command line.
	for _, s := range []string{"a", "b"} {
		name := "immuti-" + s + ".efi"
		var buf bytes.Buffer
		if err := copyVerified(t, name, &buf, m); err != nil {
			return m, err
		}
		if s != target {
			continue
		}
		dst := filepath.Join(u.esp, "EFI/Linux", fmt.Sprintf("immuti_%s_%s+%d.efi", m.Version, s, bootTries))
		tmp := filepath.Join(u.esp, "EFI/Linux", "update.tmp")
		if err := writeSync(tmp, buf.Bytes()); err != nil {
			return m, err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return m, err
		}
		run(time.Minute, "sync", "-f", dst)
	}
	return m, nil
}

func writeSync(p string, b []byte) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func copyVerified(t *tar.Reader, name string, w io.Writer, m Manifest) error {
	want, ok := m.Files[name]
	h, err := t.Next()
	if err != nil || !ok || h.Name != name || h.Size != want.Size || h.Typeflag != tar.TypeReg {
		return errf(CodeInvalid, "Update-Paket ist unvollständig (%s)", name)
	}
	sum := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(w, sum), t, make([]byte, 1<<20))
	if err != nil {
		return err
	}
	if n != want.Size || hex.EncodeToString(sum.Sum(nil)) != want.SHA256 {
		return errf(CodeInvalid, "Prüfsumme von %s stimmt nicht", name)
	}
	return nil
}
