package s3

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"net/http"
	"strings"
)

const crc64NVMEPoly = 0x9a6c9329ac4bc9b5

var (
	castagnoli = crc32.MakeTable(crc32.Castagnoli)
	nvmeTable  = crc64.MakeTable(crc64NVMEPoly)
	algos      = []string{"crc32", "crc32c", "crc64nvme", "sha1", "sha256"}
)

func newChecksum(a string) hash.Hash {
	switch strings.ToLower(a) {
	case "crc32":
		return crc32.NewIEEE()
	case "crc32c":
		return crc32.New(castagnoli)
	case "crc64nvme":
		return crc64.New(nvmeTable)
	case "sha1":
		return sha1.New()
	case "sha256":
		return sha256.New()
	}
	return nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// headerChecksum returns algorithm and value given in x-amz-checksum-*.
func headerChecksum(h http.Header) (string, string) {
	for _, a := range algos {
		if v := h.Get("X-Amz-Checksum-" + a); v != "" {
			return a, v
		}
	}
	return "", ""
}

// combineCRC returns the CRC of A||B from both CRCs and the length of B.
// poly is in reflected notation, bits is 32 or 64.
func combineCRC(poly uint64, bits int, a, b uint64, lenB int64) uint64 {
	times := func(m []uint64, v uint64) (r uint64) {
		for i := 0; v != 0; i, v = i+1, v>>1 {
			if v&1 != 0 {
				r ^= m[i]
			}
		}
		return
	}
	square := func(m []uint64) []uint64 {
		r := make([]uint64, bits)
		for i := range r {
			r[i] = times(m, m[i])
		}
		return r
	}
	m := make([]uint64, bits) // operator for one zero bit
	m[0] = poly
	for i := 1; i < bits; i++ {
		m[i] = 1 << (i - 1)
	}
	m = square(square(square(m))) // one zero byte
	for n := lenB; n > 0; n >>= 1 {
		if n&1 != 0 {
			a = times(m, a)
		}
		m = square(m)
	}
	return a ^ b
}

// multipartChecksum derives the object checksum from the part checksums.
func multipartChecksum(algo, typ string, parts []Part) string {
	if algo == "" || len(parts) == 0 {
		return ""
	}
	raw := make([][]byte, len(parts))
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p.Checksum[algo])
		if err != nil || len(b) == 0 {
			return ""
		}
		raw[i] = b
	}
	if typ == "FULL_OBJECT" {
		var acc uint64
		for i, b := range raw {
			switch algo {
			case "crc64nvme":
				acc = combineCRC(crc64NVMEPoly, 64, acc, binary.BigEndian.Uint64(b), parts[i].Size)
			case "crc32":
				acc = combineCRC(crc32.IEEE, 32, acc, uint64(binary.BigEndian.Uint32(b)), parts[i].Size)
			case "crc32c":
				acc = combineCRC(crc32.Castagnoli, 32, acc, uint64(binary.BigEndian.Uint32(b)), parts[i].Size)
			default:
				return ""
			}
		}
		if algo == "crc64nvme" {
			return b64(binary.BigEndian.AppendUint64(nil, acc))
		}
		return b64(binary.BigEndian.AppendUint32(nil, uint32(acc)))
	}
	h := newChecksum(algo)
	for _, b := range raw {
		h.Write(b)
	}
	return b64(h.Sum(nil))
}
