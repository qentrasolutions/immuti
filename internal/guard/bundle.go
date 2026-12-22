package guard

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
)

// Keygen writes <out> (private seed) and <out>.pub.
func Keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "update.key", "private key file")
	fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return err
	}
	return os.WriteFile(*out+".pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
}

var bundleFiles = []string{"root.img", "immuti-a.efi", "immuti-b.efi"}

// BuildBundle signs the files of a build directory as an update.
func BuildBundle(args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	dir := fs.String("dir", "build", "directory with root.img, immuti-a.efi and immuti-b.efi")
	ver := fs.String("version", "", "version, e.g. 1.2.3")
	keyFile := fs.String("key", "update.key", "private key")
	out := fs.String("out", "update.immuti", "output file")
	fs.Parse(args)
	if _, ok := parseVersion(*ver); !ok {
		return errf(CodeInvalid, "version must look like 1.2.3")
	}
	kb, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(string(trimNL(kb)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errf(CodeInvalid, "bad key file")
	}
	m := Manifest{Version: *ver, Product: "immuti"}
	m.Files = map[string]struct {
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}{}
	for _, n := range bundleFiles {
		f, err := os.Open(filepath.Join(*dir, n))
		if err != nil {
			return err
		}
		h := sha256.New()
		size, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		m.Files[n] = struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}{size, hex.EncodeToString(h.Sum(nil))}
	}
	raw, _ := json.Marshal(m)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), raw))
	o, err := os.Create(*out)
	if err != nil {
		return err
	}
	defer o.Close()
	t := tar.NewWriter(o)
	if err := addBytes(t, "manifest.json", raw); err != nil {
		return err
	}
	if err := addBytes(t, "manifest.sig", []byte(sig)); err != nil {
		return err
	}
	for _, n := range bundleFiles {
		f, err := os.Open(filepath.Join(*dir, n))
		if err != nil {
			return err
		}
		err = t.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: m.Files[n].Size})
		if err == nil {
			_, err = io.Copy(t, f)
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	if err := t.Close(); err != nil {
		return err
	}
	return o.Close()
}

func trimNL(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

func addBytes(t *tar.Writer, n string, b []byte) error {
	if err := t.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b))}); err != nil {
		return err
	}
	_, err := t.Write(b)
	return err
}
