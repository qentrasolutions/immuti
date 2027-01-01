package s3

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"immuti/internal/guard"
)

func sortBy[T any](s []T, less func(a, b T) bool) {
	sort.Slice(s, func(i, j int) bool { return less(s[i], s[j]) })
}

func (s *Server) objectOp(r *req) error {
	id := r.q.Get("versionId")
	if strings.HasPrefix(r.key, sosPrefix) && (r.Method == "GET" || r.Method == "HEAD") {
		if done, err := s.sosapi(r); done {
			return err
		}
	}
	switch r.Method {
	case "GET", "HEAD":
		switch {
		case r.has("retention"):
			return s.getRetention(r, id)
		case r.has("legal-hold"):
			return s.getHold(r, id)
		case r.has("tagging"):
			return s.getTags(r, id)
		case r.has("acl"):
			if _, err := s.Store.Get(r.bucket, r.key, id); err != nil {
				return err
			}
			return r.xml(200, ownerACL())
		case r.has("attributes"):
			return s.attributes(r, id)
		case r.has("uploadId"):
			return s.listParts(r)
		case r.has("torrent"):
			return errNotImpl
		}
		return s.getObject(r, id)
	case "PUT":
		switch {
		case r.has("retention"):
			return s.putRetention(r, id)
		case r.has("legal-hold"):
			return s.putHold(r, id)
		case r.has("tagging"):
			return s.putTags(r, id)
		case r.has("acl"):
			if v := r.Header.Get("X-Amz-Acl"); v == "" || v == "private" {
				return r.empty(200)
			}
			return errNotImpl
		case r.has("uploadId"):
			return s.putPart(r)
		}
		return s.putObject(r)
	case "POST":
		if r.has("uploads") {
			return s.createUpload(r)
		}
		if r.has("uploadId") {
			return s.completeUpload(r)
		}
		return errNotImpl
	case "DELETE":
		switch {
		case r.has("uploadId"):
			u, err := s.Store.Upload(r.bucket, r.key, r.q.Get("uploadId"))
			if err != nil {
				return err
			}
			if err := s.Store.Abort(r.bucket, u); err != nil {
				return err
			}
			return r.empty(204)
		case r.has("tagging"):
			if err := s.Store.SetTags(r.b, r.key, id, ""); err != nil {
				return err
			}
			return r.empty(204)
		}
		return s.deleteObject(r, id)
	}
	return &apiErr{405, "MethodNotAllowed", "The specified method is not allowed against this resource."}
}

// sosapi serves Veeam's Smart Object Storage API documents.
func (s *Server) sosapi(r *req) (bool, error) {
	var v any
	switch strings.TrimPrefix(r.key, sosPrefix) {
	case "system.xml":
		type caps struct{ CapacityInfo, UploadSessions, IAMSTS bool }
		v = struct {
			XMLName              xml.Name `xml:"SystemInfo"`
			ProtocolVersion      string
			ModelName            string
			ProtocolCapabilities caps
		}{ProtocolVersion: `"1.0"`, ModelName: `"Immuti ` + s.Version + `"`, ProtocolCapabilities: caps{CapacityInfo: true}}
	case "capacity.xml":
		var u guard.Usage
		if err := s.Guard.Call("BucketUsage", guard.NameReq{Name: r.bucket}, &u); err != nil {
			return true, err
		}
		v = struct {
			XMLName                   xml.Name `xml:"CapacityInfo"`
			Capacity, Available, Used int64
		}{Capacity: u.Used + u.Available, Available: u.Available, Used: u.Used}
	default:
		return false, nil
	}
	b, err := xml.Marshal(v)
	if err != nil {
		return true, err
	}
	b = append([]byte(xml.Header), b...)
	sum := md5.Sum(b)
	r.w.Header()["ETag"] = []string{`"` + hex.EncodeToString(sum[:]) + `"`}
	r.w.Header().Set("Content-Type", "application/xml")
	http.ServeContent(r.w, r.Request, "", time.Now(), bytes.NewReader(b))
	return true, nil
}

var keepHeaders = []string{"Content-Type", "Content-Encoding", "Content-Disposition", "Content-Language", "Cache-Control", "Expires"}

func objectHeaders(h http.Header) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range keepHeaders {
		v := h.Get(k)
		if k == "Content-Encoding" {
			// aws-chunked describes the transfer, not the object.
			var ps []string
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" && p != "aws-chunked" {
					ps = append(ps, p)
				}
			}
			v = strings.Join(ps, ",")
		}
		if v != "" {
			out[strings.ToLower(k)] = v
		}
	}
	size := 0
	for k, vs := range h {
		if l := strings.ToLower(k); strings.HasPrefix(l, "x-amz-meta-") {
			out[l] = strings.Join(vs, ",")
			size += len(l) + len(out[l])
		}
	}
	if size > 8<<10 {
		return nil, &apiErr{400, "MetadataTooLarge", "Your metadata headers exceed the maximum allowed metadata size"}
	}
	return out, nil
}

func parseTags(q string) (string, error) {
	if q == "" {
		return "", nil
	}
	v, err := url.ParseQuery(q)
	if err != nil || len(v) > 10 {
		return "", &apiErr{400, "InvalidTag", "The tag provided was not a valid tag."}
	}
	for k, x := range v {
		if len(x) != 1 || k == "" || len(k) > 128 || len(x[0]) > 256 {
			return "", &apiErr{400, "InvalidTag", "The tag provided was not a valid tag."}
		}
	}
	return v.Encode(), nil
}

// lockFor determines the retention of a new object from its headers or the
// bucket default.
func (s *Server) lockFor(r *req) (guard.Retention, error) {
	var ret guard.Retention
	mode, until, hold := r.Header.Get("X-Amz-Object-Lock-Mode"), r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"), r.Header.Get("X-Amz-Object-Lock-Legal-Hold")
	if (mode != "" || until != "" || hold != "") && !r.b.ObjectLock {
		return ret, errInvalidReq("Bucket is missing Object Lock Configuration")
	}
	if (mode == "") != (until == "") {
		return ret, errInvalidArg("x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied")
	}
	switch hold {
	case "", "OFF":
	case "ON":
		ret.Hold = true
	default:
		return ret, errInvalidArg("Legal Hold must be either of 'ON' or 'OFF'")
	}
	if mode == "" && r.b.DefaultMode == "" {
		return ret, nil
	}
	now, err := s.trustedNow()
	if err != nil {
		return ret, err
	}
	if mode != "" {
		t, err := time.Parse(time.RFC3339, until)
		if err != nil {
			return ret, errInvalidArg("The retain until date must be provided in ISO 8601 format")
		}
		return s.checkLock(guard.Retention{Mode: mode, Until: t, Hold: ret.Hold}, now)
	}
	ret.Mode = r.b.DefaultMode
	if r.b.Years {
		ret.Until = now.UTC().AddDate(r.b.DefaultDays, 0, 0)
	} else {
		ret.Until = now.UTC().AddDate(0, 0, r.b.DefaultDays)
	}
	return ret, nil
}

func (s *Server) checkLock(ret guard.Retention, now time.Time) (guard.Retention, error) {
	if ret.Mode != guard.ModeCompliance && ret.Mode != guard.ModeGovernance {
		return ret, errInvalidArg("Unknown wormMode directive.")
	}
	if !ret.Until.After(now) {
		return ret, errInvalidArg("The retain until date must be in the future!")
	}
	if ret.Until.After(now.AddDate(100, 0, 0)) {
		return ret, errInvalidArg("The retain until date must be within 100 years")
	}
	ret.Until = ret.Until.UTC()
	return ret, nil
}

func (r *req) versionHeader(v *Version) {
	if r.b.Versioning != "" {
		r.w.Header().Set("X-Amz-Version-Id", v.VersionID())
	}
}

func (s *Server) putConditions(r *req) error {
	inm, im := r.Header.Get("If-None-Match"), r.Header.Get("If-Match")
	if inm == "" && im == "" {
		return nil
	}
	v, err := s.Store.Get(r.bucket, r.key, "")
	exists := err == nil && !v.DeleteMarker
	if inm != "" {
		if inm != "*" {
			return errNotImpl
		}
		if exists {
			return errPrecond
		}
	}
	if im != "" {
		if !exists {
			return ErrNoKey
		}
		if strings.Trim(im, `"`) != v.ETag {
			return errPrecond
		}
	}
	return nil
}

func (s *Server) putObject(r *req) error {
	if r.Header.Get("X-Amz-Copy-Source") != "" {
		return s.copyObject(r)
	}
	if r.Header.Get("X-Amz-Server-Side-Encryption-Customer-Algorithm") != "" || r.has("append") {
		return errNotImpl
	}
	if err := s.putConditions(r); err != nil {
		return err
	}
	ret, err := s.lockFor(r)
	if err != nil {
		return err
	}
	h, err := objectHeaders(r.Header)
	if err != nil {
		return err
	}
	tags, err := parseTags(r.Header.Get("X-Amz-Tagging"))
	if err != nil {
		return err
	}
	body, fin, err := s.body(r, maxPut)
	if err != nil {
		return err
	}
	v := &Version{Key: r.key, Headers: h, Tags: tags, Owner: r.a.key.Access, Retention: ret}
	if err := s.Store.Put(r.b, v, body, func(n int64) error {
		d, err := fin(n)
		if err != nil {
			return err
		}
		v.ETag = hex.EncodeToString(d.md5)
		if d.algo != "" {
			v.Checksum, v.ChecksumType = map[string]string{d.algo: d.checksum}, "FULL_OBJECT"
		}
		return nil
	}); err != nil {
		return err
	}
	r.w.Header()["ETag"] = []string{`"` + v.ETag + `"`}
	r.checksumHeaders(v)
	r.sse()
	r.versionHeader(v)
	return r.empty(200)
}

func (r *req) sse() { r.w.Header().Set("X-Amz-Server-Side-Encryption", "AES256") }

func (r *req) checksumHeaders(v *Version) {
	for a, c := range v.Checksum {
		r.w.Header().Set("X-Amz-Checksum-"+a, c)
		r.w.Header().Set("X-Amz-Checksum-Type", v.ChecksumType)
	}
}

func (s *Server) latest(r *req, id string) (*Version, error) {
	v, err := s.Store.Get(r.bucket, r.key, id)
	if err != nil {
		return nil, err
	}
	if v.DeleteMarker {
		r.w.Header().Set("X-Amz-Delete-Marker", "true")
		r.versionHeader(v)
		if id != "" {
			return nil, &apiErr{405, "MethodNotAllowed", "The specified method is not allowed against this resource."}
		}
		return nil, ErrNoKey
	}
	return v, nil
}

func etagMatch(list, etag string) bool {
	for _, e := range strings.Split(list, ",") {
		if e = strings.Trim(strings.TrimPrefix(strings.TrimSpace(e), "W/"), `"`); e == "*" || e == etag {
			return true
		}
	}
	return false
}

func conditions(h http.Header, v *Version, prefix string) error {
	mod := v.Time.Truncate(time.Second)
	im, inm := h.Get(prefix+"If-Match"), h.Get(prefix+"If-None-Match")
	if im != "" && !etagMatch(im, v.ETag) {
		return errPrecond
	}
	if t, err := http.ParseTime(h.Get(prefix + "If-Unmodified-Since")); err == nil && im == "" && mod.After(t) {
		return errPrecond
	}
	notMod := &apiErr{304, "NotModified", "Not Modified"}
	if prefix != "" {
		notMod = errPrecond
	}
	if inm != "" && etagMatch(inm, v.ETag) {
		return notMod
	}
	if t, err := http.ParseTime(h.Get(prefix + "If-Modified-Since")); err == nil && inm == "" && !mod.After(t) {
		return notMod
	}
	return nil
}

// parseRange returns offset and length; ok is false when there is no usable
// range and the whole object is meant.
func parseRange(h string, size int64) (off, n int64, ok bool, err error) {
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, size, false, nil
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, size, false, nil
	}
	bad := &apiErr{416, "InvalidRange", "The requested range is not satisfiable"}
	if a == "" {
		k, e := strconv.ParseInt(b, 10, 64)
		if e != nil {
			return 0, size, false, nil
		}
		if k <= 0 || size == 0 {
			return 0, 0, false, bad
		}
		k = min(k, size)
		return size - k, k, true, nil
	}
	x, e := strconv.ParseInt(a, 10, 64)
	if e != nil || x < 0 {
		return 0, size, false, nil
	}
	y := size - 1
	if b != "" {
		if y, e = strconv.ParseInt(b, 10, 64); e != nil || y < x {
			return 0, size, false, nil
		}
		y = min(y, size-1)
	}
	if x >= size {
		return 0, 0, false, bad
	}
	return x, y - x + 1, true, nil
}

func (s *Server) getObject(r *req, id string) error {
	v, err := s.latest(r, id)
	if err != nil {
		return err
	}
	h := r.w.Header()
	h["ETag"] = []string{`"` + v.ETag + `"`}
	h.Set("Last-Modified", v.Time.Format(http.TimeFormat))
	r.versionHeader(v)
	if err := conditions(r.Header, v, ""); err != nil {
		if toAPI(err).status == 304 {
			return r.empty(304)
		}
		return err
	}
	off, n, partial, err := parseRange(r.Header.Get("Range"), v.Size)
	if err != nil {
		return err
	}
	if pn := r.q.Get("partNumber"); pn != "" {
		k, e := strconv.Atoi(pn)
		if partial || e != nil || k < 1 {
			return errInvalidReq("Cannot specify both Range header and partNumber query parameter")
		}
		if len(v.Parts) == 0 {
			if k != 1 {
				return &apiErr{416, "InvalidPartNumber", "The requested partnumber is not satisfiable"}
			}
		} else {
			h.Set("X-Amz-Mp-Parts-Count", strconv.Itoa(len(v.Parts)))
			if k > len(v.Parts) {
				return &apiErr{416, "InvalidPartNumber", "The requested partnumber is not satisfiable"}
			}
			for _, p := range v.Parts[:k-1] {
				off += p.Size
			}
			n, partial = v.Parts[k-1].Size, true
		}
	}
	h.Set("Accept-Ranges", "bytes")
	h.Set("Content-Type", "binary/octet-stream")
	for k, x := range v.Headers {
		if strings.HasPrefix(k, "x-amz-meta-") {
			h[k] = []string{x} // clients see the name as stored; Set would change its case
		} else {
			h.Set(k, x)
		}
	}
	for _, k := range keepHeaders {
		if x := r.q.Get("response-" + strings.ToLower(k)); x != "" {
			h.Set(k, x)
		}
	}
	r.sse()
	if v.Retention.Mode != "" {
		h.Set("X-Amz-Object-Lock-Mode", v.Retention.Mode)
		h.Set("X-Amz-Object-Lock-Retain-Until-Date", v.Retention.Until.Format(timeXML))
	}
	if v.Retention.Hold {
		h.Set("X-Amz-Object-Lock-Legal-Hold", "ON")
	}
	if v.Tags != "" {
		h.Set("X-Amz-Tagging-Count", strconv.Itoa(strings.Count(v.Tags, "&")+1))
	}
	if strings.EqualFold(r.Header.Get("X-Amz-Checksum-Mode"), "ENABLED") && !partial {
		r.checksumHeaders(v)
	}
	h.Set("Content-Length", strconv.FormatInt(n, 10))
	status := 200
	if partial {
		status = 206
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, off+n-1, v.Size))
	}
	if r.Method == "HEAD" {
		return r.empty(status)
	}
	var src io.ReadCloser = io.NopCloser(bytes.NewReader(nil))
	if n > 0 {
		if src, err = s.Store.Open(r.bucket, v, off, n); err != nil {
			return err
		}
	}
	defer src.Close()
	r.w.WriteHeader(status)
	k, err := copyBuf(r.w, src)
	s.Store.BytesOut.Add(k)
	if err != nil || k != n {
		// The status is already sent; only a broken connection tells the client.
		panic(http.ErrAbortHandler)
	}
	return nil
}

func (s *Server) deleteObject(r *req, id string) error {
	if !r.mayDelete(id) {
		return errPurge
	}
	v, err := s.Store.Delete(r.b, r.key, id, r.a.key.Access)
	if err == ErrNoKey || err == ErrNoVersion {
		return r.empty(204)
	}
	if err != nil {
		return err
	}
	if v.DeleteMarker {
		r.w.Header().Set("X-Amz-Delete-Marker", "true")
	}
	if id != "" {
		r.w.Header().Set("X-Amz-Version-Id", id)
	} else {
		r.versionHeader(v)
	}
	return r.empty(204)
}

// --- copy ---

func (s *Server) copySource(r *req) (Bucket, *Version, error) {
	src := r.Header.Get("X-Amz-Copy-Source")
	src, query, _ := strings.Cut(src, "?")
	id := ""
	if v, ok := strings.CutPrefix(query, "versionId="); ok {
		id = v
	}
	p, err := url.PathUnescape(src)
	if err != nil {
		return Bucket{}, nil, errInvalidArg("Invalid copy source encoding")
	}
	bn, key, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !ok || key == "" {
		return Bucket{}, nil, errInvalidArg("Copy Source must mention the source bucket and key: sourcebucket/sourcekey")
	}
	if !r.a.key.mayBucket(bn) || r.a.key.Perm != "readwrite" {
		return Bucket{}, nil, errAccess("Access Denied")
	}
	b, err := s.Store.Bucket(bn)
	if err != nil {
		return b, nil, err
	}
	v, err := s.Store.Get(bn, key, id)
	if err != nil {
		return b, nil, err
	}
	if v.DeleteMarker {
		return b, nil, ErrNoKey
	}
	return b, v, conditions(r.Header, v, "X-Amz-Copy-Source-")
}

type copyResult struct {
	XMLName      xml.Name
	NS           string `xml:"xmlns,attr"`
	LastModified string
	ETag         string
}

func (s *Server) copyObject(r *req) error {
	sb, src, err := s.copySource(r)
	if err != nil {
		return err
	}
	if src.Size > maxPut {
		return errInvalidReq("The specified copy source is larger than the maximum allowable size for a copy source: 5368709120")
	}
	replace := strings.EqualFold(r.Header.Get("X-Amz-Metadata-Directive"), "REPLACE")
	if !replace && sb.Name == r.bucket && src.Key == r.key && r.b.Versioning != "Enabled" {
		return errInvalidReq("This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata.")
	}
	ret, err := s.lockFor(r)
	if err != nil {
		return err
	}
	v := &Version{Key: r.key, Headers: src.Headers, Tags: src.Tags, Owner: r.a.key.Access, Retention: ret}
	if replace {
		if v.Headers, err = objectHeaders(r.Header); err != nil {
			return err
		}
	}
	if strings.EqualFold(r.Header.Get("X-Amz-Tagging-Directive"), "REPLACE") {
		if v.Tags, err = parseTags(r.Header.Get("X-Amz-Tagging")); err != nil {
			return err
		}
	}
	f, err := s.Store.Open(sb.Name, src, 0, src.Size)
	if err != nil {
		return err
	}
	defer f.Close()
	h := md5.New()
	if err := s.Store.Put(r.b, v, io.TeeReader(f, h), func(n int64) error {
		if n != src.Size {
			return io.ErrUnexpectedEOF
		}
		v.ETag = hex.EncodeToString(h.Sum(nil))
		return nil
	}); err != nil {
		return err
	}
	r.versionHeader(v)
	return r.xml(200, copyResult{xml.Name{Local: "CopyObjectResult"}, xmlns, v.Time.Format(timeXML), `"` + v.ETag + `"`})
}

// --- multipart ---

func (s *Server) createUpload(r *req) error {
	ret, err := s.lockFor(r)
	if err != nil {
		return err
	}
	h, err := objectHeaders(r.Header)
	if err != nil {
		return err
	}
	tags, err := parseTags(r.Header.Get("X-Amz-Tagging"))
	if err != nil {
		return err
	}
	u := &Upload{Key: r.key, Headers: h, Tags: tags, Owner: r.a.key.Access, Retention: ret}
	if a := strings.ToLower(r.Header.Get("X-Amz-Checksum-Algorithm")); a != "" {
		if newChecksum(a) == nil {
			return errInvalidReq("Unsupported checksum algorithm")
		}
		u.Algo, u.AlgoType = a, r.Header.Get("X-Amz-Checksum-Type")
		if u.AlgoType == "" {
			u.AlgoType = "COMPOSITE"
			if a == "crc64nvme" {
				u.AlgoType = "FULL_OBJECT"
			}
		}
		if (u.AlgoType == "FULL_OBJECT" && strings.HasPrefix(a, "sha")) || (u.AlgoType == "COMPOSITE" && a == "crc64nvme") || (u.AlgoType != "FULL_OBJECT" && u.AlgoType != "COMPOSITE") {
			return errInvalidReq("The checksum type is not supported for this algorithm")
		}
		r.w.Header().Set("X-Amz-Checksum-Algorithm", strings.ToUpper(a))
		r.w.Header().Set("X-Amz-Checksum-Type", u.AlgoType)
	}
	if err := s.Store.CreateUpload(r.bucket, u); err != nil {
		return err
	}
	r.sse()
	return r.xml(200, struct {
		XMLName               xml.Name `xml:"InitiateMultipartUploadResult"`
		NS                    string   `xml:"xmlns,attr"`
		Bucket, Key, UploadId string
	}{NS: xmlns, Bucket: r.bucket, Key: r.key, UploadId: u.ID})
}

func (s *Server) putPart(r *req) error {
	n, err := strconv.Atoi(r.q.Get("partNumber"))
	if err != nil || n < 1 || n > 10000 {
		return errInvalidArg("Part number must be an integer between 1 and 10000, inclusive")
	}
	u, err := s.Store.Upload(r.bucket, r.key, r.q.Get("uploadId"))
	if err != nil {
		return err
	}
	p := &Part{Num: n}
	if r.Header.Get("X-Amz-Copy-Source") != "" {
		return s.copyPart(r, u, p)
	}
	body, fin, err := s.body(r, maxPut)
	if err != nil {
		return err
	}
	if err := s.Store.PutPart(r.bucket, u, p, body, func(k int64) error {
		d, err := fin(k)
		if err != nil {
			return err
		}
		p.ETag = hex.EncodeToString(d.md5)
		if d.algo != "" {
			p.Checksum = map[string]string{d.algo: d.checksum}
		}
		return nil
	}); err != nil {
		return err
	}
	r.w.Header()["ETag"] = []string{`"` + p.ETag + `"`}
	for a, c := range p.Checksum {
		r.w.Header().Set("X-Amz-Checksum-"+a, c)
	}
	r.sse()
	return r.empty(200)
}

func (s *Server) copyPart(r *req, u *Upload, p *Part) error {
	sb, src, err := s.copySource(r)
	if err != nil {
		return err
	}
	off, n := int64(0), src.Size
	if h := r.Header.Get("X-Amz-Copy-Source-Range"); h != "" {
		var ok bool
		if off, n, ok, err = parseRange(h, src.Size); err != nil || !ok {
			return errInvalidArg("The x-amz-copy-source-range value must be of the form bytes=first-last")
		}
	}
	if n > maxPut {
		return errInvalidReq("Copy range too large")
	}
	f, err := s.Store.Open(sb.Name, src, off, n)
	if err != nil {
		return err
	}
	defer f.Close()
	h := md5.New()
	w := io.Writer(h)
	ck := newChecksum(u.Algo)
	if ck != nil {
		w = io.MultiWriter(h, ck)
	}
	if err := s.Store.PutPart(r.bucket, u, p, io.TeeReader(f, w), func(k int64) error {
		if k != n {
			return io.ErrUnexpectedEOF
		}
		p.ETag = hex.EncodeToString(h.Sum(nil))
		if ck != nil {
			p.Checksum = map[string]string{u.Algo: b64(ck.Sum(nil))}
		}
		return nil
	}); err != nil {
		return err
	}
	return r.xml(200, copyResult{xml.Name{Local: "CopyPartResult"}, xmlns, p.Time.Format(timeXML), `"` + p.ETag + `"`})
}

func (s *Server) listParts(r *req) error {
	u, err := s.Store.Upload(r.bucket, r.key, r.q.Get("uploadId"))
	if err != nil {
		return err
	}
	ps, err := s.Store.Parts(u.ID)
	if err != nil {
		return err
	}
	after, limit := atoi(r.q.Get("part-number-marker"), 0), max(1, min(atoi(r.q.Get("max-parts"), 1000), 1000))
	type part struct {
		PartNumber   int
		LastModified string
		ETag         string
		Size         int64
	}
	out := struct {
		XMLName               xml.Name `xml:"ListPartsResult"`
		NS                    string   `xml:"xmlns,attr"`
		Bucket, Key, UploadId string
		Initiator, Owner      owner
		StorageClass          string
		PartNumberMarker      int
		NextPartNumberMarker  int
		MaxParts              int
		IsTruncated           bool
		Part                  []part
	}{NS: xmlns, Bucket: r.bucket, Key: r.key, UploadId: u.ID, Initiator: theOwner, Owner: theOwner, StorageClass: "STANDARD", PartNumberMarker: after, MaxParts: limit}
	for _, p := range ps {
		if p.Num <= after {
			continue
		}
		if len(out.Part) == limit {
			out.IsTruncated = true
			break
		}
		out.Part = append(out.Part, part{p.Num, p.Time.Format(timeXML), `"` + p.ETag + `"`, p.Size})
		out.NextPartNumberMarker = p.Num
	}
	return r.xml(200, out)
}

func (s *Server) completeUpload(r *req) error {
	var in struct {
		XMLName xml.Name `xml:"CompleteMultipartUpload"`
		Part    []struct {
			PartNumber int
			ETag       string
		}
	}
	if err := s.readXML(r, &in); err != nil {
		return err
	}
	u, err := s.Store.Upload(r.bucket, r.key, r.q.Get("uploadId"))
	if err != nil {
		return err
	}
	if err := s.putConditions(r); err != nil {
		return err
	}
	if len(in.Part) == 0 || len(in.Part) > 10000 {
		return errMalformed
	}
	have, err := s.Store.Parts(u.ID)
	if err != nil {
		return err
	}
	byNum := map[int]Part{}
	for _, p := range have {
		byNum[p.Num] = p
	}
	v := &Version{Key: u.Key, Headers: u.Headers, Tags: u.Tags, Owner: u.Owner, Retention: u.Retention}
	sum := md5.New()
	last := 0
	for i, x := range in.Part {
		if x.PartNumber <= last {
			return &apiErr{400, "InvalidPartOrder", "The list of parts was not in ascending order."}
		}
		last = x.PartNumber
		p, ok := byNum[x.PartNumber]
		if !ok || p.ETag != strings.Trim(x.ETag, `"`) {
			return &apiErr{400, "InvalidPart", "One or more of the specified parts could not be found."}
		}
		if p.Size < minPart && i < len(in.Part)-1 {
			return &apiErr{400, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size."}
		}
		raw, _ := hex.DecodeString(p.ETag)
		sum.Write(raw)
		v.Size += p.Size
		v.Parts = append(v.Parts, p)
	}
	v.ETag = fmt.Sprintf("%s-%d", hex.EncodeToString(sum.Sum(nil)), len(v.Parts))
	if c := multipartChecksum(u.Algo, u.AlgoType, v.Parts); c != "" {
		if u.AlgoType == "COMPOSITE" {
			c = fmt.Sprintf("%s-%d", c, len(v.Parts))
		}
		if a, want := headerChecksum(r.Header); a == u.Algo && want != "" && want != c && want+"-"+strconv.Itoa(len(v.Parts)) != c {
			return errDigest
		}
		v.Checksum, v.ChecksumType = map[string]string{u.Algo: c}, u.AlgoType
	}
	// A default retention starts when the object comes into existence, not when
	// the upload began.
	if r.b.DefaultMode != "" {
		def, err := s.lockFor(&req{Request: &http.Request{Header: http.Header{}}, b: r.b})
		if err != nil {
			return err
		}
		if v.Retention.Mode == def.Mode && def.Until.After(v.Retention.Until) {
			def.Hold = v.Retention.Hold
			v.Retention = def
		}
	}
	if err := s.Store.Complete(r.b, u, v); err != nil {
		return err
	}
	r.versionHeader(v)
	r.sse()
	out := struct {
		XMLName           xml.Name `xml:"CompleteMultipartUploadResult"`
		NS                string   `xml:"xmlns,attr"`
		Location          string
		Bucket, Key, ETag string
		ChecksumCRC32     string `xml:",omitempty"`
		ChecksumCRC32C    string `xml:",omitempty"`
		ChecksumCRC64NVME string `xml:",omitempty"`
		ChecksumSHA1      string `xml:",omitempty"`
		ChecksumSHA256    string `xml:",omitempty"`
		ChecksumType      string `xml:",omitempty"`
	}{NS: xmlns, Location: "https://" + r.Host + "/" + r.bucket + "/" + uriEncode(r.key, false), Bucket: r.bucket, Key: r.key, ETag: `"` + v.ETag + `"`,
		ChecksumCRC32: v.Checksum["crc32"], ChecksumCRC32C: v.Checksum["crc32c"], ChecksumCRC64NVME: v.Checksum["crc64nvme"],
		ChecksumSHA1: v.Checksum["sha1"], ChecksumSHA256: v.Checksum["sha256"], ChecksumType: v.ChecksumType}
	return r.xml(200, out)
}

// --- lock and tags ---

type retentionXML struct {
	XMLName         xml.Name `xml:"Retention"`
	NS              string   `xml:"xmlns,attr,omitempty"`
	Mode            string
	RetainUntilDate string
}

type holdXML struct {
	XMLName xml.Name `xml:"LegalHold"`
	NS      string   `xml:"xmlns,attr,omitempty"`
	Status  string
}

func (s *Server) lockTarget(r *req, id string) (*Version, error) {
	if !r.b.ObjectLock {
		return nil, errInvalidReq("Bucket is missing Object Lock Configuration")
	}
	return s.latest(r, id)
}

func (s *Server) getRetention(r *req, id string) error {
	v, err := s.lockTarget(r, id)
	if err != nil {
		return err
	}
	if v.Retention.Mode == "" {
		return &apiErr{404, "NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration"}
	}
	return r.xml(200, retentionXML{NS: xmlns, Mode: v.Retention.Mode, RetainUntilDate: v.Retention.Until.Format(timeXML)})
}

func (s *Server) putRetention(r *req, id string) error {
	v, err := s.lockTarget(r, id)
	if err != nil {
		return err
	}
	var in retentionXML
	if err := s.readXML(r, &in); err != nil {
		return err
	}
	now, err := s.trustedNow()
	if err != nil {
		return err
	}
	var ret guard.Retention
	if in.Mode != "" || in.RetainUntilDate != "" {
		t, err := time.Parse(time.RFC3339, in.RetainUntilDate)
		if err != nil {
			return errMalformed
		}
		ret = guard.Retention{Mode: in.Mode, Until: t.UTC()}
		// A shorter period must be reported as denied, so check that first.
		if err := guard.CheckExtend(v.Retention, ret, now); err == nil {
			if ret, err = s.checkLock(ret, now); err != nil {
				return err
			}
		}
	}
	if err := s.Store.SetRetention(r.b, r.key, v.VersionID(), ret); err != nil {
		return err
	}
	return r.empty(200)
}

func (s *Server) getHold(r *req, id string) error {
	v, err := s.lockTarget(r, id)
	if err != nil {
		return err
	}
	st := "OFF"
	if v.Retention.Hold {
		st = "ON"
	}
	return r.xml(200, holdXML{NS: xmlns, Status: st})
}

func (s *Server) putHold(r *req, id string) error {
	v, err := s.lockTarget(r, id)
	if err != nil {
		return err
	}
	var in holdXML
	if err := s.readXML(r, &in); err != nil {
		return err
	}
	if in.Status != "ON" && in.Status != "OFF" {
		return errMalformed
	}
	if err := s.Store.SetHold(r.b, r.key, v.VersionID(), in.Status == "ON"); err != nil {
		return err
	}
	return r.empty(200)
}

type tagging struct {
	XMLName xml.Name                      `xml:"Tagging"`
	NS      string                        `xml:"xmlns,attr,omitempty"`
	Tags    []struct{ Key, Value string } `xml:"TagSet>Tag"`
}

func (s *Server) getTags(r *req, id string) error {
	v, err := s.latest(r, id)
	if err != nil {
		return err
	}
	q, _ := url.ParseQuery(v.Tags)
	out := tagging{NS: xmlns}
	for k, x := range q {
		out.Tags = append(out.Tags, struct{ Key, Value string }{k, x[0]})
	}
	sortBy(out.Tags, func(a, b struct{ Key, Value string }) bool { return a.Key < b.Key })
	r.versionHeader(v)
	return r.xml(200, out)
}

func (s *Server) putTags(r *req, id string) error {
	var in tagging
	if err := s.readXML(r, &in); err != nil {
		return err
	}
	q := url.Values{}
	for _, t := range in.Tags {
		q.Add(t.Key, t.Value)
	}
	tags, err := parseTags(q.Encode())
	if err != nil {
		return err
	}
	if err := s.Store.SetTags(r.b, r.key, id, tags); err != nil {
		return err
	}
	return r.empty(200)
}

func (s *Server) attributes(r *req, id string) error {
	v, err := s.latest(r, id)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, h := range r.Header.Values("X-Amz-Object-Attributes") {
		for _, a := range strings.Split(h, ",") {
			want[strings.TrimSpace(a)] = true
		}
	}
	type cks struct {
		ChecksumCRC32     string `xml:",omitempty"`
		ChecksumCRC32C    string `xml:",omitempty"`
		ChecksumCRC64NVME string `xml:",omitempty"`
		ChecksumSHA1      string `xml:",omitempty"`
		ChecksumSHA256    string `xml:",omitempty"`
		ChecksumType      string `xml:",omitempty"`
	}
	type parts struct{ PartsCount int }
	out := struct {
		XMLName      xml.Name `xml:"GetObjectAttributesResponse"`
		NS           string   `xml:"xmlns,attr"`
		ETag         string   `xml:",omitempty"`
		Checksum     *cks
		ObjectParts  *parts
		StorageClass string `xml:",omitempty"`
		ObjectSize   *int64 `xml:",omitempty"`
	}{NS: xmlns}
	if want["ETag"] {
		out.ETag = v.ETag
	}
	if want["Checksum"] && len(v.Checksum) > 0 {
		out.Checksum = &cks{v.Checksum["crc32"], v.Checksum["crc32c"], v.Checksum["crc64nvme"], v.Checksum["sha1"], v.Checksum["sha256"], v.ChecksumType}
	}
	if want["ObjectParts"] && len(v.Parts) > 0 {
		out.ObjectParts = &parts{len(v.Parts)}
	}
	if want["StorageClass"] {
		out.StorageClass = "STANDARD"
	}
	if want["ObjectSize"] {
		out.ObjectSize = &v.Size
	}
	r.w.Header().Set("Last-Modified", v.Time.Format(http.TimeFormat))
	r.versionHeader(v)
	return r.xml(200, out)
}
