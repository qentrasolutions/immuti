package s3

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"immuti/internal/guard"
)

const (
	xmlns       = "http://s3.amazonaws.com/doc/2006-03-01/"
	maxPut      = 5 << 30
	minPart     = 5 << 20
	sosPrefix   = ".system-d26a9498-cb7c-4a87-a44a-8ae204f5ba6c/"
	timeXML     = "2006-01-02T15:04:05.000Z"
	maxKeyBytes = 1024
)

type apiErr struct {
	status    int
	code, msg string
}

func (e *apiErr) Error() string { return e.code + ": " + e.msg }

func errAccess(m string) error     { return &apiErr{403, "AccessDenied", m} }
func errInvalidArg(m string) error { return &apiErr{400, "InvalidArgument", m} }
func errInvalidReq(m string) error { return &apiErr{400, "InvalidRequest", m} }

var (
	errMalformed = &apiErr{400, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema."}
	errNotImpl   = &apiErr{501, "NotImplemented", "A header or query you provided implies functionality that is not implemented."}
	errPrecond   = &apiErr{412, "PreconditionFailed", "At least one of the pre-conditions you specified did not hold"}
	errDigest    = &apiErr{400, "BadDigest", "The Content-MD5 or checksum value that you specified did not match what the server received."}
)

func toAPI(err error) *apiErr {
	var a *apiErr
	if errors.As(err, &a) {
		return a
	}
	switch {
	case errors.Is(err, ErrNoBucket):
		return &apiErr{404, "NoSuchBucket", "The specified bucket does not exist"}
	case errors.Is(err, ErrNoKey), errors.Is(err, os.ErrNotExist):
		return &apiErr{404, "NoSuchKey", "The specified key does not exist."}
	case errors.Is(err, ErrNoVersion):
		return &apiErr{404, "NoSuchVersion", "The specified version does not exist."}
	case errors.Is(err, ErrNoUpload):
		return &apiErr{404, "NoSuchUpload", "The specified multipart upload does not exist."}
	case errors.Is(err, ErrExists), guard.IsCode(err, guard.CodeExists):
		return &apiErr{409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it."}
	case errors.Is(err, ErrNotEmpty):
		return &apiErr{409, "BucketNotEmpty", "The bucket you tried to delete is not empty"}
	case guard.IsCode(err, guard.CodeLocked):
		return &apiErr{403, "AccessDenied", "Access Denied because object protected by object lock."}
	case guard.IsCode(err, guard.CodeInvalid):
		return &apiErr{400, "InvalidArgument", err.Error()}
	case isFull(err):
		return &apiErr{507, "InsufficientStorage", "The storage pool or bucket quota is exhausted."}
	case errors.Is(err, io.ErrUnexpectedEOF):
		return &apiErr{400, "IncompleteBody", "You did not provide the number of bytes specified by the Content-Length HTTP header"}
	}
	return &apiErr{500, "InternalError", "We encountered an internal error. Please try again."}
}

// Server handles the S3 protocol.
type Server struct {
	Store   *Store
	Guard   WORM
	FindKey func(access string) *Key
	Region  string
	Version string
	// Alarm reports decoy contacts and other security events.
	Alarm func(e guard.Event)
	// Log receives one line per request.
	Log func(line string)

	nowMu sync.Mutex
	nowAt time.Time
	nowV  time.Time
}

// trustedNow asks the guard at most once per second.
func (s *Server) trustedNow() (time.Time, error) {
	s.nowMu.Lock()
	defer s.nowMu.Unlock()
	if d := time.Since(s.nowAt); !s.nowAt.IsZero() && d < time.Second {
		return s.nowV.Add(d), nil
	}
	var st guard.ClockStatus
	if err := s.Guard.Call("Now", nil, &st); err != nil {
		return time.Time{}, err
	}
	s.nowAt, s.nowV = time.Now(), st.Wall
	return st.Wall, nil
}

type req struct {
	*http.Request
	w      *respWriter
	q      url.Values
	bucket string
	key    string
	a      *authResult
	b      Bucket
	id     string
}

type respWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (w *respWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}
func (w *respWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (r *req) has(p string) bool { _, ok := r.q[p]; return ok }

func (s *Server) ServeHTTP(rw http.ResponseWriter, hr *http.Request) {
	start := time.Now()
	s.Store.Requests.Add(1)
	w := &respWriter{ResponseWriter: rw}
	r := &req{Request: hr, w: w, q: hr.URL.Query(), id: newID(start)[16:]}
	r.bucket, r.key, _ = strings.Cut(strings.TrimPrefix(hr.URL.Path, "/"), "/")
	w.Header().Set("Server", "Immuti")
	w.Header().Set("X-Amz-Request-Id", strings.ToUpper(r.id))
	err := s.handle(r)
	code := "-"
	if err != nil {
		e := toAPI(err)
		code = e.code
		if e.status == 500 {
			fmt.Fprintf(os.Stderr, "s3: %s %s: %v\n", hr.Method, hr.URL.Path, err)
		}
		if w.status == 0 {
			if e.status >= 400 && hr.ContentLength > 1<<20 {
				w.Header().Set("Connection", "close") // do not read the rest of a large body
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(e.status)
			if hr.Method != "HEAD" {
				out, _ := xml.Marshal(struct {
					XMLName   xml.Name `xml:"Error"`
					Code      string
					Message   string
					Resource  string
					RequestId string
				}{Code: e.code, Message: e.msg, Resource: hr.URL.Path, RequestId: strings.ToUpper(r.id)})
				w.Write(append([]byte(xml.Header), out...))
			}
		}
	}
	who := "-"
	if r.a != nil {
		who = r.a.key.Access
	}
	ip, _, _ := net.SplitHostPort(hr.RemoteAddr)
	if s.Log != nil {
		s.Log(fmt.Sprintf("%s s3 %s %s %s %q %q %d %s %d %d %dms", start.UTC().Format(timeXML), ip, who, hr.Method, hr.URL.EscapedPath(),
			canonicalQuery(r.q, "X-Amz-Signature"), w.status, code, max(hr.ContentLength, 0), w.n, time.Since(start).Milliseconds()))
	}
}

func (s *Server) handle(r *req) error {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.bucket != "" {
		if b, err := s.Store.Bucket(r.bucket); err == nil && b.Honeypot {
			s.Alarm(guard.Event{Kind: "honeypot", Severity: "critical", Source: ip, Msg: "Zugriff auf Köder-Bucket " + r.bucket + " (" + r.Method + ")"})
		}
	}
	a, err := authenticate(r.Request, r.q, s.FindKey, time.Now())
	if err != nil {
		if r.Header.Get("Authorization") != "" || r.has("X-Amz-Signature") {
			s.Alarm(guard.Event{Kind: "s3.auth.failed", Severity: "warning", Source: ip, Msg: "S3-Anmeldung abgelehnt: " + toAPI(err).code})
		}
		return err
	}
	r.a = a
	if a.key.Honeypot {
		s.Alarm(guard.Event{Kind: "honeypot", Severity: "critical", Actor: a.key.Access, Source: ip, Msg: "Köder-Schlüssel " + a.key.Name + " wurde verwendet"})
		return errAccess("Access Denied")
	}
	if r.bucket == "" {
		if r.Method != "GET" {
			return &apiErr{405, "MethodNotAllowed", "The specified method is not allowed against this resource."}
		}
		return s.listBuckets(r)
	}
	if !a.key.mayBucket(r.bucket) {
		return errAccess("Access Denied")
	}
	if len(r.key) > maxKeyBytes || strings.ContainsRune(r.key, 0) {
		return &apiErr{400, "KeyTooLongError", "Your key is too long or contains invalid characters"}
	}
	if r.key == "" && r.Method == "PUT" && !hasSub(r) {
		return s.createBucket(r)
	}
	if r.b, err = s.Store.Bucket(r.bucket); err != nil {
		return err
	}
	if !permitted(a.key.Perm, r) {
		return errAccess("Access Denied")
	}
	if r.key == "" {
		return s.bucketOp(r)
	}
	return s.objectOp(r)
}

func hasSub(r *req) bool {
	for _, k := range []string{"versioning", "object-lock", "policy", "acl", "cors", "lifecycle", "encryption", "tagging", "replication", "notification", "website", "logging", "publicAccessBlock", "ownershipControls", "accelerate", "requestPayment"} {
		if r.has(k) {
			return true
		}
	}
	return false
}

func permitted(perm string, r *req) bool {
	read := r.Method == "GET" || r.Method == "HEAD"
	switch perm {
	case "readwrite":
		return true
	case "readonly":
		return read
	case "writeonly":
		// Data cannot be read or deleted; listings are needed by most clients.
		if r.Method == "DELETE" || (r.Method == "POST" && r.has("delete")) {
			return r.has("uploadId")
		}
		return r.Method != "GET" || r.key == "" || r.has("uploadId")
	}
	return false
}

func (r *req) xml(status int, v any) error {
	b, err := xml.Marshal(v)
	if err != nil {
		return err
	}
	r.w.Header().Set("Content-Type", "application/xml")
	r.w.Header().Set("Content-Length", strconv.Itoa(len(b)+len(xml.Header)))
	r.w.WriteHeader(status)
	r.w.Write([]byte(xml.Header))
	r.w.Write(b)
	return nil
}

func (r *req) empty(status int) error { r.w.WriteHeader(status); return nil }

// readXML reads a small, verified request document.
func (s *Server) readXML(r *req, v any) error {
	body, fin, err := s.body(r, 2<<20)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if _, err := fin(int64(len(b))); err != nil {
		return err
	}
	if len(b) == 0 {
		return errMalformed
	}
	if xml.Unmarshal(b, v) != nil {
		return errMalformed
	}
	return nil
}

type digest struct {
	md5      []byte
	algo     string
	checksum string
}

// body returns the decoded payload and a function that validates every digest
// the client announced. Nothing is stored before validation succeeded.
func (s *Server) body(r *req, limit int64) (io.Reader, func(int64) (digest, error), error) {
	size := r.ContentLength
	var src io.Reader = r.Body
	var cr *chunkReader
	wantSHA := ""
	switch p := r.a.payload; p {
	case streamSigned, streamSignedT, streamPlainT:
		n, err := strconv.ParseInt(r.Header.Get("X-Amz-Decoded-Content-Length"), 10, 64)
		if err != nil || n < 0 {
			return nil, nil, &apiErr{411, "MissingContentLength", "You must provide the X-Amz-Decoded-Content-Length HTTP header."}
		}
		size = n
		cr = newChunkReader(r.Body, r.a)
		src = cr
	case unsigned:
	default:
		if b, err := hex.DecodeString(p); err != nil || len(b) != 32 {
			return nil, nil, errInvalidArg("Invalid x-amz-content-sha256")
		}
		wantSHA = p
	}
	if size < 0 {
		return nil, nil, &apiErr{411, "MissingContentLength", "You must provide the Content-Length HTTP header."}
	}
	if size > limit {
		return nil, nil, &apiErr{400, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size"}
	}
	var wantMD5 []byte
	if m := r.Header.Get("Content-Md5"); m != "" {
		var err error
		if wantMD5, err = base64.StdEncoding.DecodeString(m); err != nil || len(wantMD5) != 16 {
			return nil, nil, &apiErr{400, "InvalidDigest", "The Content-MD5 you specified is not valid."}
		}
	}
	algo, wantCk := headerChecksum(r.Header)
	if t := strings.ToLower(r.Header.Get("X-Amz-Trailer")); algo == "" && cr != nil && t != "" {
		algo = strings.TrimPrefix(t, "x-amz-checksum-")
		if newChecksum(algo) == nil {
			return nil, nil, errInvalidReq("Unsupported checksum algorithm")
		}
	}
	hm := md5.New()
	ws := []io.Writer{hm}
	var hs, hc hash.Hash
	if wantSHA != "" {
		hs = sha256.New()
		ws = append(ws, hs)
	}
	if algo != "" {
		hc = newChecksum(algo)
		ws = append(ws, hc)
	}
	in := io.TeeReader(io.LimitReader(src, size), parallel(ws, size))
	fin := func(n int64) (digest, error) {
		s.Store.BytesIn.Add(n)
		var d digest
		if n != size {
			return d, io.ErrUnexpectedEOF
		}
		if cr != nil {
			// Consume the final chunk with its signature and trailers.
			if k, err := cr.Read(make([]byte, 1)); k != 0 || err != io.EOF {
				if err != nil && err != io.EOF {
					return d, err
				}
				return d, errBadChunk
			}
			if wantCk == "" && algo != "" {
				if wantCk = cr.Trailer.Get("X-Amz-Checksum-" + algo); wantCk == "" {
					return d, errBadChunk
				}
			}
		}
		d.md5 = hm.Sum(nil)
		if wantMD5 != nil && string(wantMD5) != string(d.md5) {
			return d, errDigest
		}
		if hs != nil && hex.EncodeToString(hs.Sum(nil)) != wantSHA {
			return d, errSHA
		}
		if hc != nil {
			d.algo, d.checksum = algo, b64(hc.Sum(nil))
			if wantCk != d.checksum {
				return d, errDigest
			}
		}
		return d, nil
	}
	return in, fin, nil
}

// parallel spreads digests of large bodies over CPU cores. MD5 alone limits a
// single stream to a few hundred MB/s.
func parallel(ws []io.Writer, size int64) io.Writer {
	if len(ws) == 1 || size < 256<<10 {
		return io.MultiWriter(ws...)
	}
	return parWriter(ws)
}

type parWriter []io.Writer

func (p parWriter) Write(b []byte) (int, error) {
	if len(b) < 64<<10 {
		for _, w := range p {
			w.Write(b)
		}
		return len(b), nil
	}
	var wg sync.WaitGroup
	for _, w := range p[1:] {
		wg.Add(1)
		go func() { defer wg.Done(); w.Write(b) }()
	}
	p[0].Write(b)
	wg.Wait()
	return len(b), nil
}

// --- service and bucket operations ---

type owner struct {
	ID          string
	DisplayName string
}

var theOwner = owner{"immuti", "immuti"}

func (s *Server) listBuckets(r *req) error {
	type bkt struct{ Name, CreationDate string }
	var out struct {
		XMLName xml.Name `xml:"ListAllMyBucketsResult"`
		NS      string   `xml:"xmlns,attr"`
		Owner   owner
		Buckets struct{ Bucket []bkt }
	}
	out.NS, out.Owner = xmlns, theOwner
	for _, b := range s.Store.Buckets() {
		if r.a.key.mayBucket(b.Name) {
			out.Buckets.Bucket = append(out.Buckets.Bucket, bkt{b.Name, b.Created.Format(timeXML)})
		}
	}
	sortBy(out.Buckets.Bucket, func(a, b bkt) bool { return a.Name < b.Name })
	return r.xml(200, out)
}

func (s *Server) createBucket(r *req) error {
	if !r.a.key.AllowCreate || r.a.key.Perm != "readwrite" {
		return errAccess("This key may not create buckets")
	}
	if !guard.ValidName(r.bucket) {
		return &apiErr{400, "InvalidBucketName", "The specified bucket is not valid."}
	}
	if r.ContentLength > 0 {
		var cfg struct{ LocationConstraint string }
		if err := s.readXML(r, &cfg); err != nil {
			return err
		}
	}
	b := Bucket{Name: r.bucket, Tenant: r.a.key.Tenant, ObjectLock: strings.EqualFold(r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled"), "true")}
	if err := s.Store.CreateBucket(b, r.a.key.Access); err != nil {
		return err
	}
	r.w.Header().Set("Location", "/"+r.bucket)
	return r.empty(200)
}

type lockConfig struct {
	XMLName           xml.Name `xml:"ObjectLockConfiguration"`
	NS                string   `xml:"xmlns,attr,omitempty"`
	ObjectLockEnabled string   `xml:",omitempty"`
	Rule              *struct {
		DefaultRetention struct {
			Mode  string
			Days  int `xml:",omitempty"`
			Years int `xml:",omitempty"`
		}
	}
}

// SetDefaultRetention validates and stores a bucket default.
func SetDefaultRetention(b *Bucket, mode string, days int, years bool) error {
	if !b.ObjectLock {
		return errInvalidReq("Bucket is missing Object Lock Configuration")
	}
	if mode == "" && days == 0 {
		b.DefaultMode, b.DefaultDays, b.Years = "", 0, false
		return nil
	}
	limit := 36500
	if years {
		limit = 100
	}
	if (mode != guard.ModeCompliance && mode != guard.ModeGovernance) || days < 1 || days > limit {
		return errMalformed
	}
	b.DefaultMode, b.DefaultDays, b.Years = mode, days, years
	return nil
}

// SetKeepDays validates and stores the automatic purge of old versions.
func SetKeepDays(b *Bucket, days int) error {
	if days < 0 || days > 36500 {
		return errInvalidArg("keep_days must be between 0 and 36500")
	}
	if days > 0 && !b.ObjectLock {
		return errInvalidReq("Bucket is missing Object Lock Configuration")
	}
	b.KeepDays = days
	return nil
}

var errPurge = &apiErr{403, "AccessDenied", "This key may not permanently delete object versions"}

// mayDelete reports whether the key may delete this version. Without the right
// to purge, a delete may only add a marker.
func (r *req) mayDelete(id string) bool {
	return !r.a.key.NoPurge || (id == "" && r.b.Versioning == "Enabled")
}

func (s *Server) bucketOp(r *req) error {
	if r.a.key.NoPurge && (r.Method == "PUT" || r.Method == "DELETE") {
		return errAccess("This key may not change the bucket configuration")
	}
	switch r.Method {
	case "HEAD":
		r.w.Header().Set("X-Amz-Bucket-Region", s.Region)
		return r.empty(200)
	case "DELETE":
		if hasSub(r) {
			return r.empty(204)
		}
		if !r.a.key.AllowCreate {
			return errAccess("This key may not delete buckets")
		}
		if err := s.Store.DeleteBucket(r.bucket, r.a.key.Access); err != nil {
			return err
		}
		return r.empty(204)
	case "POST":
		if r.has("delete") {
			return s.deleteObjects(r)
		}
		return errNotImpl
	case "PUT":
		return s.putBucketConfig(r)
	case "GET":
	default:
		return &apiErr{405, "MethodNotAllowed", "The specified method is not allowed against this resource."}
	}
	notSet := func(code, msg string) error { return &apiErr{404, code, msg} }
	switch {
	case r.has("location"):
		reg := s.Region
		if reg == "us-east-1" {
			reg = ""
		}
		return r.xml(200, struct {
			XMLName xml.Name `xml:"LocationConstraint"`
			NS      string   `xml:"xmlns,attr"`
			V       string   `xml:",chardata"`
		}{NS: xmlns, V: reg})
	case r.has("versioning"):
		return r.xml(200, struct {
			XMLName xml.Name `xml:"VersioningConfiguration"`
			NS      string   `xml:"xmlns,attr"`
			Status  string   `xml:",omitempty"`
		}{NS: xmlns, Status: r.b.Versioning})
	case r.has("object-lock"):
		if !r.b.ObjectLock {
			return notSet("ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket")
		}
		c := lockConfig{NS: xmlns, ObjectLockEnabled: "Enabled"}
		if r.b.DefaultMode != "" {
			c.Rule = &struct {
				DefaultRetention struct {
					Mode  string
					Days  int `xml:",omitempty"`
					Years int `xml:",omitempty"`
				}
			}{}
			c.Rule.DefaultRetention.Mode = r.b.DefaultMode
			if r.b.Years {
				c.Rule.DefaultRetention.Years = r.b.DefaultDays
			} else {
				c.Rule.DefaultRetention.Days = r.b.DefaultDays
			}
		}
		return r.xml(200, c)
	case r.has("acl"):
		return r.xml(200, ownerACL())
	case r.has("policy"):
		return notSet("NoSuchBucketPolicy", "The bucket policy does not exist")
	case r.has("policyStatus"):
		return notSet("NoSuchBucketPolicy", "The bucket policy does not exist")
	case r.has("lifecycle"):
		return notSet("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist")
	case r.has("cors"):
		return notSet("NoSuchCORSConfiguration", "The CORS configuration does not exist")
	case r.has("tagging"):
		return notSet("NoSuchTagSet", "The TagSet does not exist")
	case r.has("replication"):
		return notSet("ReplicationConfigurationNotFoundError", "The replication configuration was not found")
	case r.has("website"):
		return notSet("NoSuchWebsiteConfiguration", "The specified bucket does not have a website configuration")
	case r.has("ownershipControls"):
		return notSet("OwnershipControlsNotFoundError", "The bucket ownership controls were not found")
	case r.has("encryption"):
		type sse struct {
			SSEAlgorithm string `xml:"ApplyServerSideEncryptionByDefault>SSEAlgorithm"`
		}
		return r.xml(200, struct {
			XMLName xml.Name `xml:"ServerSideEncryptionConfiguration"`
			NS      string   `xml:"xmlns,attr"`
			Rule    sse
		}{NS: xmlns, Rule: sse{"AES256"}})
	case r.has("publicAccessBlock"):
		return r.xml(200, struct {
			XMLName               xml.Name `xml:"PublicAccessBlockConfiguration"`
			NS                    string   `xml:"xmlns,attr"`
			BlockPublicAcls       bool
			IgnorePublicAcls      bool
			BlockPublicPolicy     bool
			RestrictPublicBuckets bool
		}{NS: xmlns, BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true})
	case r.has("notification"):
		return r.xml(200, struct {
			XMLName xml.Name `xml:"NotificationConfiguration"`
			NS      string   `xml:"xmlns,attr"`
		}{NS: xmlns})
	case r.has("logging"):
		return r.xml(200, struct {
			XMLName xml.Name `xml:"BucketLoggingStatus"`
			NS      string   `xml:"xmlns,attr"`
		}{NS: xmlns})
	case r.has("requestPayment"):
		return r.xml(200, struct {
			XMLName xml.Name `xml:"RequestPaymentConfiguration"`
			NS      string   `xml:"xmlns,attr"`
			Payer   string
		}{NS: xmlns, Payer: "BucketOwner"})
	case r.has("uploads"):
		return s.listUploads(r)
	case r.has("versions"):
		return s.listVersions(r)
	}
	return s.listObjects(r)
}

func ownerACL() any {
	type grantee struct {
		XSI  string `xml:"xmlns:xsi,attr"`
		Type string `xml:"xsi:type,attr"`
		owner
	}
	type grant struct {
		Grantee    grantee
		Permission string
	}
	return struct {
		XMLName xml.Name `xml:"AccessControlPolicy"`
		NS      string   `xml:"xmlns,attr"`
		Owner   owner
		Grants  []grant `xml:"AccessControlList>Grant"`
	}{NS: xmlns, Owner: theOwner, Grants: []grant{{grantee{"http://www.w3.org/2001/XMLSchema-instance", "CanonicalUser", theOwner}, "FULL_CONTROL"}}}
}

func (s *Server) putBucketConfig(r *req) error {
	switch {
	case r.has("versioning"):
		var c struct {
			XMLName xml.Name `xml:"VersioningConfiguration"`
			Status  string
		}
		if err := s.readXML(r, &c); err != nil {
			return err
		}
		if c.Status != "Enabled" && c.Status != "Suspended" {
			return errMalformed
		}
		if err := s.Store.UpdateBucket(r.bucket, func(b *Bucket) error {
			if b.ObjectLock && c.Status != "Enabled" {
				return &apiErr{409, "InvalidBucketState", "An Object Lock configuration is present on this bucket, so the versioning state cannot be changed."}
			}
			b.Versioning = c.Status
			return nil
		}); err != nil {
			return err
		}
		return r.empty(200)
	case r.has("object-lock"):
		var c lockConfig
		if err := s.readXML(r, &c); err != nil {
			return err
		}
		if c.ObjectLockEnabled != "Enabled" {
			return errMalformed
		}
		var old, now Bucket
		if err := s.Store.UpdateBucket(r.bucket, func(b *Bucket) error {
			old = *b
			if b.Versioning != "Enabled" {
				return &apiErr{409, "InvalidBucketState", "Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration"}
			}
			b.ObjectLock = true
			if c.Rule == nil {
				return SetDefaultRetention(b, "", 0, false)
			}
			d := c.Rule.DefaultRetention
			if (d.Days == 0) == (d.Years == 0) {
				return errMalformed
			}
			if err := SetDefaultRetention(b, d.Mode, d.Days+d.Years, d.Years > 0); err != nil {
				return err
			}
			now = *b
			return nil
		}); err != nil {
			return err
		}
		s.Alarm(guard.Event{Kind: "bucket.retention", Actor: r.a.key.Access, Msg: fmt.Sprintf("Standardaufbewahrung von %s: %d %s (zuvor %d)", r.bucket, now.DefaultDays, now.DefaultMode, old.DefaultDays)})
		return r.empty(200)
	case r.has("acl"):
		if v := r.Header.Get("X-Amz-Acl"); v == "" || v == "private" {
			return r.empty(200)
		}
	}
	return errNotImpl
}

// --- listings ---

func (s *Server) listArgs(r *req) (ListQuery, func(string) string, error) {
	q := ListQuery{Prefix: r.q.Get("prefix"), Delimiter: r.q.Get("delimiter"), Max: 1000}
	if m := r.q.Get("max-keys"); m != "" {
		n, err := strconv.Atoi(m)
		if err != nil || n < 0 {
			return q, nil, errInvalidArg("Invalid max-keys")
		}
		q.Max = min(n, 1000)
	}
	enc := func(v string) string { return v }
	switch r.q.Get("encoding-type") {
	case "url":
		enc = func(v string) string { return uriEncode(v, false) }
	case "":
	default:
		return q, nil, errInvalidArg("Invalid Encoding Method specified in Request")
	}
	return q, enc, nil
}

type prefixXML struct{ Prefix string }

type objXML struct {
	Key               string
	LastModified      string
	ETag              string
	ChecksumAlgorithm string `xml:",omitempty"`
	ChecksumType      string `xml:",omitempty"`
	Size              int64
	Owner             *owner `xml:",omitempty"`
	StorageClass      string
}

func (s *Server) listObjects(r *req) error {
	q, enc, err := s.listArgs(r)
	if err != nil {
		return err
	}
	v2 := r.q.Get("list-type") == "2"
	token := r.q.Get("continuation-token")
	if v2 {
		q.After = r.q.Get("start-after")
		if token != "" {
			b, err := base64.RawURLEncoding.DecodeString(token)
			if err != nil {
				return errInvalidArg("The continuation token provided is incorrect")
			}
			q.After = string(b)
		}
	} else {
		q.After = r.q.Get("marker")
	}
	var es []ListEntry
	more := false
	if q.Max > 0 {
		if es, more, err = s.Store.List(r.bucket, q); err != nil {
			return err
		}
	}
	out := struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		NS                    string   `xml:"xmlns,attr"`
		Name                  string
		Prefix                string
		Marker                *string `xml:",omitempty"`
		NextMarker            string  `xml:",omitempty"`
		StartAfter            string  `xml:",omitempty"`
		ContinuationToken     string  `xml:",omitempty"`
		NextContinuationToken string  `xml:",omitempty"`
		KeyCount              *int    `xml:",omitempty"`
		MaxKeys               int
		Delimiter             string `xml:",omitempty"`
		EncodingType          string `xml:",omitempty"`
		IsTruncated           bool
		Contents              []objXML
		CommonPrefixes        []prefixXML
	}{NS: xmlns, Name: r.bucket, Prefix: enc(q.Prefix), MaxKeys: q.Max, Delimiter: enc(q.Delimiter), EncodingType: r.q.Get("encoding-type"), IsTruncated: more}
	last := ""
	for _, e := range es {
		if e.Version == nil {
			out.CommonPrefixes = append(out.CommonPrefixes, prefixXML{enc(e.Prefix)})
			last = e.Prefix
			continue
		}
		v := e.Version
		last = v.Key
		o := objXML{Key: enc(v.Key), LastModified: v.Time.Format(timeXML), ETag: `"` + v.ETag + `"`, Size: v.Size, StorageClass: "STANDARD", ChecksumType: v.ChecksumType}
		for a := range v.Checksum {
			o.ChecksumAlgorithm = strings.ToUpper(a)
		}
		if !v2 || r.q.Get("fetch-owner") == "true" {
			o.Owner = &theOwner
		}
		out.Contents = append(out.Contents, o)
	}
	if v2 {
		n := len(es)
		out.KeyCount, out.ContinuationToken, out.StartAfter = &n, token, enc(r.q.Get("start-after"))
		if more {
			out.NextContinuationToken = base64.RawURLEncoding.EncodeToString([]byte(last))
		}
	} else {
		m := enc(q.After)
		out.Marker = &m
		if more {
			out.NextMarker = enc(last)
		}
	}
	return r.xml(200, out)
}

func (s *Server) listVersions(r *req) error {
	q, enc, err := s.listArgs(r)
	if err != nil {
		return err
	}
	q.Versions = true
	q.After = r.q.Get("key-marker")
	if id := r.q.Get("version-id-marker"); id != "" {
		if q.After == "" {
			return errInvalidArg("A version-id marker cannot be specified without a key marker.")
		}
		v, err := s.Store.Get(r.bucket, q.After, id)
		switch {
		case err == nil:
			q.AfterID = v.ID
		case validID(id):
			q.AfterID = id // the version was deleted between two pages
		default:
			return errInvalidArg("Invalid version id specified")
		}
	}
	var es []ListEntry
	more := false
	if q.Max > 0 {
		if es, more, err = s.Store.List(r.bucket, q); err != nil {
			return err
		}
	}
	type entry struct {
		XMLName      xml.Name
		Key          string
		VersionId    string
		IsLatest     bool
		LastModified string
		ETag         string `xml:",omitempty"`
		Size         *int64 `xml:",omitempty"`
		StorageClass string `xml:",omitempty"`
		Owner        owner
	}
	out := struct {
		XMLName             xml.Name `xml:"ListVersionsResult"`
		NS                  string   `xml:"xmlns,attr"`
		Name                string
		Prefix              string
		KeyMarker           string
		VersionIdMarker     string
		NextKeyMarker       string `xml:",omitempty"`
		NextVersionIdMarker string `xml:",omitempty"`
		MaxKeys             int
		Delimiter           string `xml:",omitempty"`
		EncodingType        string `xml:",omitempty"`
		IsTruncated         bool
		Entries             []entry
		CommonPrefixes      []prefixXML
	}{NS: xmlns, Name: r.bucket, Prefix: enc(q.Prefix), KeyMarker: enc(q.After), VersionIdMarker: r.q.Get("version-id-marker"), MaxKeys: q.Max,
		Delimiter: enc(q.Delimiter), EncodingType: r.q.Get("encoding-type"), IsTruncated: more}
	for _, e := range es {
		if e.Version == nil {
			out.CommonPrefixes = append(out.CommonPrefixes, prefixXML{enc(e.Prefix)})
			out.NextKeyMarker, out.NextVersionIdMarker = enc(e.Prefix), ""
			continue
		}
		v := e.Version
		x := entry{XMLName: xml.Name{Local: "Version"}, Key: enc(v.Key), VersionId: v.VersionID(), IsLatest: e.IsLatest, LastModified: v.Time.Format(timeXML), Owner: theOwner}
		if v.DeleteMarker {
			x.XMLName.Local = "DeleteMarker"
		} else {
			x.ETag, x.Size, x.StorageClass = `"`+v.ETag+`"`, &v.Size, "STANDARD"
		}
		out.Entries = append(out.Entries, x)
		out.NextKeyMarker, out.NextVersionIdMarker = enc(v.Key), v.VersionID()
	}
	if !more {
		out.NextKeyMarker, out.NextVersionIdMarker = "", ""
	}
	return r.xml(200, out)
}

func (s *Server) listUploads(r *req) error {
	us, err := s.Store.Uploads(r.bucket, r.q.Get("prefix"), 1000)
	if err != nil {
		return err
	}
	type up struct {
		Key          string
		UploadId     string
		Initiator    owner
		Owner        owner
		StorageClass string
		Initiated    string
	}
	out := struct {
		XMLName     xml.Name `xml:"ListMultipartUploadsResult"`
		NS          string   `xml:"xmlns,attr"`
		Bucket      string
		Prefix      string
		MaxUploads  int
		IsTruncated bool
		Upload      []up
	}{NS: xmlns, Bucket: r.bucket, Prefix: r.q.Get("prefix"), MaxUploads: 1000}
	for _, u := range us {
		out.Upload = append(out.Upload, up{u.Key, u.ID, theOwner, theOwner, "STANDARD", u.Time.Format(timeXML)})
	}
	return r.xml(200, out)
}

func (s *Server) deleteObjects(r *req) error {
	var in struct {
		XMLName xml.Name `xml:"Delete"`
		Quiet   bool
		Object  []struct{ Key, VersionId string }
	}
	if err := s.readXML(r, &in); err != nil {
		return err
	}
	if len(in.Object) == 0 || len(in.Object) > 1000 {
		return errMalformed
	}
	type deleted struct {
		Key                   string
		VersionId             string `xml:",omitempty"`
		DeleteMarker          bool   `xml:",omitempty"`
		DeleteMarkerVersionId string `xml:",omitempty"`
	}
	type failed struct{ Key, VersionId, Code, Message string }
	out := struct {
		XMLName xml.Name `xml:"DeleteResult"`
		NS      string   `xml:"xmlns,attr"`
		Deleted []deleted
		Error   []failed
	}{NS: xmlns}
	type res struct {
		d deleted
		f *failed
	}
	rs := make([]res, len(in.Object))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, o := range in.Object {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			if !r.mayDelete(o.VersionId) {
				rs[i].f = &failed{o.Key, o.VersionId, errPurge.code, errPurge.msg}
				return
			}
			v, err := s.Store.Delete(r.b, o.Key, o.VersionId, r.a.key.Access)
			if err != nil && !errors.Is(err, ErrNoKey) && !errors.Is(err, ErrNoVersion) {
				e := toAPI(err)
				rs[i].f = &failed{o.Key, o.VersionId, e.code, e.msg}
				return
			}
			rs[i].d = deleted{Key: o.Key, VersionId: o.VersionId}
			if v != nil && v.DeleteMarker {
				rs[i].d.DeleteMarker, rs[i].d.DeleteMarkerVersionId = true, v.VersionID()
			}
		}()
	}
	wg.Wait()
	for _, x := range rs {
		if x.f != nil {
			out.Error = append(out.Error, *x.f)
		} else if !in.Quiet {
			out.Deleted = append(out.Deleted, x.d)
		}
	}
	return r.xml(200, out)
}
