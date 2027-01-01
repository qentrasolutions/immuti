package s3

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Key is an S3 credential with its permissions.
type Key struct {
	Access      string    `json:"access"`
	Secret      string    `json:"secret,omitempty"`
	Name        string    `json:"name"`
	Tenant      string    `json:"tenant,omitempty"`
	Buckets     []string  `json:"buckets"` // names, or "*"
	Perm        string    `json:"perm"`    // readwrite, readonly, writeonly
	AllowCreate bool      `json:"allow_create"`
	NoPurge     bool      `json:"no_purge,omitempty"` // deleting only hides objects, old versions stay
	Disabled    bool      `json:"disabled"`
	Honeypot    bool      `json:"honeypot,omitempty"`
	Expires     time.Time `json:"expires,omitzero"`
	Created     time.Time `json:"created"`
}

func (k *Key) mayBucket(b string) bool {
	for _, x := range k.Buckets {
		if x == "*" || x == b {
			return true
		}
	}
	return false
}

const (
	algV4         = "AWS4-HMAC-SHA256"
	emptySHA      = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	unsigned      = "UNSIGNED-PAYLOAD"
	streamSigned  = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	streamSignedT = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	streamPlainT  = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	isoFmt        = "20060102T150405Z"
	maxSkew       = 15 * time.Minute
)

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	io.WriteString(h, s)
	return h.Sum(nil)
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func signingKey(secret, date, region, service string) []byte {
	return mac(mac(mac(mac([]byte("AWS4"+secret), date), region), service), "aws4_request")
}

// uriEncode follows the SigV4 rules, which differ from net/url.
func uriEncode(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~', c == '/' && !slash:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values, skip string) string {
	var ps []string
	for k, vs := range q {
		if k == skip {
			continue
		}
		for _, v := range vs {
			ps = append(ps, uriEncode(k, true)+"="+uriEncode(v, true))
		}
	}
	sort.Strings(ps)
	return strings.Join(ps, "&")
}

func canonicalRequest(r *http.Request, q url.Values, signed []string, payload, skip string) string {
	var h strings.Builder
	for _, n := range signed {
		var v string
		switch n {
		case "host":
			v = r.Host
		case "content-length":
			v = strconv.FormatInt(r.ContentLength, 10)
		default:
			vs := r.Header.Values(n)
			t := make([]string, len(vs))
			for i := range vs {
				t[i] = strings.Join(strings.Fields(vs[i]), " ")
			}
			v = strings.Join(t, ",")
		}
		h.WriteString(n + ":" + v + "\n")
	}
	return strings.Join([]string{r.Method, uriEncode(r.URL.Path, false), canonicalQuery(q, skip), h.String(), strings.Join(signed, ";"), payload}, "\n")
}

type authResult struct {
	key     *Key
	payload string // declared payload hash
	// for chunk signatures
	seed, scope, date string
	sk                []byte
}

func mustSign(r *http.Request, signed []string) bool {
	set := map[string]bool{}
	for _, s := range signed {
		set[s] = true
	}
	if !set["host"] {
		return false
	}
	// Unsigned x-amz-* headers could be injected, e.g. to drop a retention.
	for n := range r.Header {
		if l := strings.ToLower(n); strings.HasPrefix(l, "x-amz-") && l != "x-amz-content-sha256" && !set[l] {
			return false
		}
	}
	return true
}

// authenticate verifies a header or presigned SigV4 signature.
func authenticate(r *http.Request, q url.Values, find func(string) *Key, now time.Time) (*authResult, error) {
	var cred, sig, date string
	var signed []string
	res := &authResult{}
	skip := ""
	if q.Get("X-Amz-Algorithm") != "" {
		if q.Get("X-Amz-Algorithm") != algV4 {
			return nil, errInvalidArg("Unsupported signature algorithm")
		}
		cred, sig, date, skip = q.Get("X-Amz-Credential"), q.Get("X-Amz-Signature"), q.Get("X-Amz-Date"), "X-Amz-Signature"
		signed = strings.Split(q.Get("X-Amz-SignedHeaders"), ";")
		res.payload = unsigned
		exp, err := strconv.Atoi(q.Get("X-Amz-Expires"))
		t, terr := time.Parse(isoFmt, date)
		if err != nil || terr != nil || exp < 1 || exp > 604800 {
			return nil, errInvalidArg("Invalid presigned parameters")
		}
		if now.After(t.Add(time.Duration(exp)*time.Second)) || t.After(now.Add(maxSkew)) {
			return nil, errAccess("Request has expired")
		}
	} else {
		a := r.Header.Get("Authorization")
		if a == "" {
			return nil, errAccess("Access Denied")
		}
		rest, ok := strings.CutPrefix(a, algV4)
		if !ok {
			return nil, errInvalidArg("Only AWS Signature Version 4 is supported")
		}
		for _, f := range strings.Split(rest, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(f), "=")
			switch k {
			case "Credential":
				cred = v
			case "SignedHeaders":
				signed = strings.Split(v, ";")
			case "Signature":
				sig = v
			}
		}
		date = r.Header.Get("X-Amz-Date")
		if date == "" {
			if t, err := http.ParseTime(r.Header.Get("Date")); err == nil {
				date = t.UTC().Format(isoFmt)
			}
		}
		t, err := time.Parse(isoFmt, date)
		if err != nil {
			return nil, errAccess("Missing or invalid date")
		}
		if d := now.Sub(t); d > maxSkew || d < -maxSkew {
			return nil, &apiErr{403, "RequestTimeTooSkewed", "The difference between the request time and the server's time is too large."}
		}
		if res.payload = r.Header.Get("X-Amz-Content-Sha256"); res.payload == "" {
			return nil, &apiErr{400, "InvalidRequest", "Missing required header for this request: x-amz-content-sha256"}
		}
	}
	p := strings.Split(cred, "/")
	if len(p) < 5 || p[len(p)-1] != "aws4_request" || p[len(p)-2] != "s3" || len(date) < 8 || p[len(p)-4] != date[:8] {
		return nil, errAccess("Invalid credential scope")
	}
	n := len(p)
	k := find(strings.Join(p[:n-4], "/"))
	if k == nil {
		return nil, &apiErr{403, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."}
	}
	if !mustSign(r, signed) {
		return nil, errAccess("There were headers present in the request which were not signed")
	}
	res.key, res.date, res.scope = k, date, strings.Join(p[n-4:], "/")
	res.sk = signingKey(k.Secret, p[n-4], p[n-3], p[n-2])
	cr := canonicalRequest(r, q, signed, res.payload, skip)
	want := hex.EncodeToString(mac(res.sk, algV4+"\n"+date+"\n"+res.scope+"\n"+sha([]byte(cr))))
	if !hmac.Equal([]byte(want), []byte(sig)) {
		return nil, &apiErr{403, "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided."}
	}
	res.seed = sig
	if k.Disabled || (!k.Expires.IsZero() && now.After(k.Expires)) {
		return nil, errAccess("Key is disabled or expired")
	}
	return res, nil
}

var (
	errBadChunk = &apiErr{400, "InvalidChunkSizeError", "Malformed aws-chunked body"}
	errChunkSig = &apiErr{403, "SignatureDoesNotMatch", "Chunk signature does not match"}
	errSHA      = &apiErr{400, "XAmzContentSHA256Mismatch", "The provided 'x-amz-content-sha256' header does not match what was computed."}
)

// chunkReader decodes aws-chunked bodies and verifies chunk signatures.
type chunkReader struct {
	r        *bufio.Reader
	a        *authResult
	signed   bool
	trailers bool
	left     int64
	h        hash.Hash
	sig      string
	prev     string
	first    bool
	done     bool
	err      error
	Trailer  http.Header
}

func newChunkReader(r io.Reader, a *authResult) *chunkReader {
	return &chunkReader{r: bufio.NewReaderSize(r, 128<<10), a: a, signed: a.payload != streamPlainT, prev: a.seed, first: true,
		trailers: a.payload != streamSigned, h: sha256.New(), Trailer: http.Header{}}
}

func (c *chunkReader) line() (string, error) {
	b, err := c.r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		} else if errors.Is(err, bufio.ErrBufferFull) {
			err = errBadChunk
		}
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (c *chunkReader) endChunk() error {
	if !c.signed {
		return nil
	}
	want := hex.EncodeToString(mac(c.a.sk, strings.Join([]string{"AWS4-HMAC-SHA256-PAYLOAD", c.a.date, c.a.scope, c.prev, emptySHA, hex.EncodeToString(c.h.Sum(nil))}, "\n")))
	if !hmac.Equal([]byte(want), []byte(c.sig)) {
		return errChunkSig
	}
	c.prev = want
	c.h.Reset()
	return nil
}

func (c *chunkReader) header() error {
	if !c.first {
		if l, err := c.line(); err != nil {
			return err
		} else if l != "" {
			return errBadChunk
		}
	}
	c.first = false
	l, err := c.line()
	if err != nil {
		return err
	}
	size, ext, _ := strings.Cut(l, ";")
	n, err := strconv.ParseInt(size, 16, 64)
	if err != nil || n < 0 {
		return errBadChunk
	}
	c.sig = strings.TrimPrefix(ext, "chunk-signature=")
	c.left = n
	if n > 0 {
		return nil
	}
	if err := c.endChunk(); err != nil {
		return err
	}
	c.done = true
	if c.trailers {
		return c.readTrailers()
	}
	return nil
}

func (c *chunkReader) readTrailers() error {
	var canon bytes.Buffer
	sig := ""
	for i := 0; i < 32; i++ {
		l, err := c.line()
		if errors.Is(err, io.ErrUnexpectedEOF) || l == "" && err == nil {
			break
		}
		if err != nil {
			return err
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return errBadChunk
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if k == "x-amz-trailer-signature" {
			sig = v
			continue
		}
		canon.WriteString(k + ":" + v + "\n")
		c.Trailer.Set(k, v)
	}
	if c.signed {
		want := hex.EncodeToString(mac(c.a.sk, strings.Join([]string{"AWS4-HMAC-SHA256-TRAILER", c.a.date, c.a.scope, c.prev, sha(canon.Bytes())}, "\n")))
		if !hmac.Equal([]byte(want), []byte(sig)) {
			return errChunkSig
		}
	}
	return nil
}

func (c *chunkReader) Read(b []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	for c.left == 0 {
		if c.done {
			c.err = io.EOF
			return 0, io.EOF
		}
		if c.err = c.header(); c.err != nil {
			return 0, c.err
		}
	}
	if int64(len(b)) > c.left {
		b = b[:c.left]
	}
	n, err := c.r.Read(b)
	if c.signed {
		c.h.Write(b[:n])
	}
	c.left -= int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err == nil && c.left == 0 {
		err = c.endChunk()
	}
	c.err = err
	return n, err
}
