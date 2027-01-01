// Package s3 implements the S3 API on top of sealed files.
//
// Every object version is one file: the data, followed by a JSON trailer with
// all metadata. The file is written, flushed and sealed by the guard before the
// request is answered. A Pebble index provides ordered listings; it can be
// rebuilt from the files at any time and is never trusted for retention.
package s3

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cockroachdb/pebble"

	"immuti/internal/guard"
)

// WORM is the part of the guard the store depends on.
type WORM interface {
	Call(method string, in, out any) error
}

type Part struct {
	Num      int               `json:"n"`
	File     string            `json:"f"` // relative to the bucket directory
	Size     int64             `json:"s"`
	ETag     string            `json:"e"`
	Checksum map[string]string `json:"c,omitempty"`
	Time     time.Time         `json:"t"`
}

// Version is the metadata of one object version.
type Version struct {
	Key          string            `json:"key"`
	ID           string            `json:"id"`             // internal, sorts newest first
	Null         bool              `json:"null,omitempty"` // presented as version "null"
	Size         int64             `json:"size"`
	ETag         string            `json:"etag"`
	Time         time.Time         `json:"time"`
	DeleteMarker bool              `json:"dm,omitempty"`
	Headers      map[string]string `json:"h,omitempty"` // content-type, x-amz-meta-*
	Tags         string            `json:"tags,omitempty"`
	Checksum     map[string]string `json:"ck,omitempty"`
	ChecksumType string            `json:"ckt,omitempty"`
	Parts        []Part            `json:"parts,omitempty"`
	Owner        string            `json:"owner,omitempty"`
	Retention    guard.Retention   `json:"ret,omitzero"`
}

func (v *Version) VersionID() string {
	if v.Null {
		return "null"
	}
	return v.ID
}

type Upload struct {
	ID        string            `json:"id"`
	Key       string            `json:"key"`
	Time      time.Time         `json:"time"`
	Headers   map[string]string `json:"h,omitempty"`
	Tags      string            `json:"tags,omitempty"`
	Algo      string            `json:"algo,omitempty"`
	AlgoType  string            `json:"algo_type,omitempty"`
	Owner     string            `json:"owner,omitempty"`
	Retention guard.Retention   `json:"ret,omitzero"`
}

type Bucket struct {
	Name        string    `json:"name"`
	Created     time.Time `json:"created"`
	Versioning  string    `json:"versioning"` // "", Enabled, Suspended
	ObjectLock  bool      `json:"object_lock"`
	DefaultMode string    `json:"default_mode,omitempty"`
	DefaultDays int       `json:"default_days,omitempty"`
	Years       bool      `json:"years,omitempty"` // DefaultDays was given in years
	Quota       int64     `json:"quota,omitempty"`
	Honeypot    bool      `json:"honeypot,omitempty"`
	Tenant      string    `json:"tenant,omitempty"`
	KeepDays    int       `json:"keep_days,omitempty"` // purge versions this long after they were replaced or deleted
}

type Stats struct {
	Objects int64 `json:"objects"`
	Bytes   int64 `json:"bytes"`
}

var (
	ErrNoBucket  = errors.New("no such bucket")
	ErrNoKey     = errors.New("no such key")
	ErrNoVersion = errors.New("no such version")
	ErrNoUpload  = errors.New("no such upload")
	ErrExists    = errors.New("bucket exists")
	ErrNotEmpty  = errors.New("bucket not empty")
)

type Store struct {
	root string
	db   *pebble.DB
	worm WORM

	mu      sync.RWMutex
	buckets map[string]*Bucket
	keyLock [256]sync.Mutex // per object key
	upLock  [256]sync.Mutex // per upload; always taken before keyLock

	BytesIn, BytesOut, Requests atomic.Int64
}

// statsMerger adds two int64 pairs, so counters need no read-modify-write.
var statsMerger = &pebble.Merger{Name: "immuti.stats", Merge: func(_, v []byte) (pebble.ValueMerger, error) {
	m := &statsVal{}
	return m, m.add(v)
}}

type statsVal struct{ a, b int64 }

func (m *statsVal) add(v []byte) error {
	if len(v) != 16 {
		return errors.New("bad stats value")
	}
	m.a += int64(binary.LittleEndian.Uint64(v))
	m.b += int64(binary.LittleEndian.Uint64(v[8:]))
	return nil
}
func (m *statsVal) MergeNewer(v []byte) error { return m.add(v) }
func (m *statsVal) MergeOlder(v []byte) error { return m.add(v) }
func (m *statsVal) Finish(bool) ([]byte, io.Closer, error) {
	return encStats(m.a, m.b), nil, nil
}
func encStats(a, b int64) []byte {
	return binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, uint64(a)), uint64(b))
}

// OpenStore opens the index in dir and rebuilds it when it is missing.
func OpenStore(root, dir string, worm WORM) (*Store, error) {
	fresh := false
	marker := filepath.Join(dir, "COMPLETE")
	if _, err := os.Stat(marker); err != nil {
		fresh = true
		if err := os.RemoveAll(filepath.Join(dir, "db")); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	db, err := pebble.Open(filepath.Join(dir, "db"), &pebble.Options{Merger: statsMerger, Logger: quiet{},
		MaxOpenFiles: 1000, MemTableSize: 32 << 20, MaxConcurrentCompactions: func() int { return 2 }})
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, db: db, worm: worm, buckets: map[string]*Bucket{}}
	if fresh {
		if err := s.rebuild(); err != nil {
			db.Close()
			return nil, err
		}
		if err := db.Flush(); err != nil {
			return nil, err
		}
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			return nil, err
		}
	}
	if err := s.scan([]byte("b/"), func(_, v []byte) error {
		var b Bucket
		if err := json.Unmarshal(v, &b); err != nil {
			return err
		}
		s.buckets[b.Name] = &b
		return nil
	}); err != nil {
		return nil, err
	}
	return s, s.recover()
}

// An intent marks a version file from its creation until it is in the index.
// Without it, a crash in between would leave a file nobody knows about.
func intentKey(bucket, id string) []byte { return []byte("i/" + bucket + "\x00" + id) }

// recover finishes or discards uploads that a crash interrupted. A file that
// cannot be handled now, for example because the pool is full, keeps its intent.
func (s *Store) recover() error {
	var todo [][2]string
	if err := s.scan([]byte("i/"), func(k, _ []byte) error {
		b, id, _ := strings.Cut(string(k[2:]), "\x00")
		todo = append(todo, [2]string{b, id})
		return nil
	}); err != nil {
		return err
	}
	for _, t := range todo {
		if err := s.finish(t[0], t[1]); err != nil {
			log.Printf("recover %s/%s: %v", t[0], t[1], err)
		}
	}
	return nil
}

func (s *Store) finish(bucket, id string) error {
	p := s.path(bucket, verFile(id))
	b := s.buckets[bucket]
	if b == nil || unsealed(p) {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return s.db.Delete(intentKey(bucket, id), pebble.NoSync)
	}
	// Sealing had begun, so the file may be locked already: finish the job.
	v, err := readTrailer(p)
	if err != nil {
		return err
	}
	if err := s.sealVersion(*b, v); err != nil {
		return err
	}
	return s.index(*b, v, s.dropUpload(bucket, v))
}

// unsealed reports whether the guard has not taken over the file; also true
// when it does not exist.
func unsealed(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil {
		return os.IsNotExist(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && fi.Mode()&0o200 != 0
}

// dropUpload returns the index changes that end the multipart upload of v.
func (s *Store) dropUpload(bucket string, v *Version) func(*pebble.Batch) {
	if len(v.Parts) == 0 {
		return nil
	}
	id, _, _ := strings.Cut(filepath.Base(v.Parts[0].File), ".")
	return func(batch *pebble.Batch) {
		batch.Delete(upKey(bucket, v.Key, id), nil)
		pre := []byte("p/" + id + "\x00")
		batch.DeleteRange(pre, upper(pre), nil)
	}
}

type quiet struct{}

func (quiet) Infof(string, ...any)      {}
func (quiet) Errorf(f string, a ...any) { fmt.Fprintf(os.Stderr, "index: "+f+"\n", a...) }
func (quiet) Fatalf(f string, a ...any) { fmt.Fprintf(os.Stderr, "index: "+f+"\n", a...); os.Exit(1) }

func (s *Store) Close() error { return s.db.Close() }

func upper(p []byte) []byte {
	u := bytes.Clone(p)
	for i := len(u) - 1; i >= 0; i-- {
		if u[i]++; u[i] != 0 {
			return u[:i+1]
		}
	}
	return nil
}

func (s *Store) scan(prefix []byte, fn func(k, v []byte) error) error {
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: prefix, UpperBound: upper(prefix)})
	if err != nil {
		return err
	}
	defer it.Close()
	for ok := it.First(); ok; ok = it.Next() {
		if err := fn(it.Key(), it.Value()); err != nil {
			return err
		}
	}
	return it.Error()
}

func objPrefix(bucket, key string) []byte { return []byte("o/" + bucket + "\x00" + key + "\x00") }
func objKey(bucket string, v *Version) []byte {
	return append(objPrefix(bucket, v.Key), v.ID...)
}
func upKey(bucket, key, id string) []byte {
	return []byte("u/" + bucket + "\x00" + key + "\x00" + id)
}
func partKey(id string, n int) []byte { return fmt.Appendf(nil, "p/%s\x00%05d", id, n) }

// newID sorts newest first. The first 16 digits are the inverted time.
func newID(t time.Time) string {
	var r [8]byte
	rand.Read(r[:])
	return fmt.Sprintf("%016x%s", uint64(1<<63-1)-uint64(t.UnixNano()), hex.EncodeToString(r[:]))
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

func verFile(id string) string { return filepath.Join("v", id[29:], id) }

func stripe(bucket, key string) uint32 {
	h := uint32(2166136261)
	for _, c := range []byte(bucket + "\x00" + key) {
		h = (h ^ uint32(c)) * 16777619
	}
	return h % 256
}

func (s *Store) lockUpload(id string) func() {
	m := &s.upLock[stripe("", id)]
	m.Lock()
	return m.Unlock
}

func (s *Store) lock(bucket, key string) func() {
	m := &s.keyLock[stripe(bucket, key)]
	m.Lock()
	return m.Unlock
}

// --- buckets ---

func (s *Store) Bucket(name string) (Bucket, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b := s.buckets[name]
	if b == nil {
		return Bucket{}, ErrNoBucket
	}
	return *b, nil
}

func (s *Store) Buckets() []Bucket {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Bucket, 0, len(s.buckets))
	for _, b := range s.buckets {
		out = append(out, *b)
	}
	return out
}

func (s *Store) Stats(name string) Stats {
	v, c, err := s.db.Get([]byte("s/" + name))
	if err != nil {
		return Stats{}
	}
	defer c.Close()
	var m statsVal
	m.add(v)
	return Stats{m.a, m.b}
}

func (s *Store) putBucket(b Bucket) error {
	j, _ := json.Marshal(b)
	// The copy next to the data allows a rebuild without the index.
	if err := writeFileSync(filepath.Join(s.root, b.Name, "bucket.json"), j); err != nil {
		return err
	}
	return s.db.Set([]byte("b/"+b.Name), j, pebble.Sync)
}

func writeFileSync(p string, b []byte) error {
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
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
	if err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (s *Store) CreateBucket(b Bucket, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets[b.Name] != nil {
		return ErrExists
	}
	if err := s.worm.Call("BucketCreate", guard.NameReq{Name: b.Name, Quota: b.Quota, Actor: actor}, nil); err != nil {
		return err
	}
	if b.ObjectLock {
		b.Versioning = "Enabled"
	}
	b.Created = time.Now().UTC().Truncate(time.Millisecond)
	if err := s.putBucket(b); err != nil {
		return err
	}
	s.buckets[b.Name] = &b
	return nil
}

func (s *Store) UpdateBucket(name string, fn func(*Bucket) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[name]
	if b == nil {
		return ErrNoBucket
	}
	n := *b
	if err := fn(&n); err != nil {
		return err
	}
	if n.Quota != b.Quota {
		if err := s.worm.Call("BucketQuota", guard.NameReq{Name: name, Quota: n.Quota}, nil); err != nil {
			return err
		}
	}
	if err := s.putBucket(n); err != nil {
		return err
	}
	s.buckets[name] = &n
	return nil
}

func (s *Store) DeleteBucket(name, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets[name] == nil {
		return ErrNoBucket
	}
	stop := errors.New("stop")
	for _, p := range []string{"o/", "u/"} {
		if err := s.scan([]byte(p+name+"\x00"), func(_, _ []byte) error { return stop }); err == stop {
			return ErrNotEmpty
		} else if err != nil {
			return err
		}
	}
	dir := filepath.Join(s.root, name)
	cfg, _ := os.ReadFile(filepath.Join(dir, "bucket.json"))
	os.Remove(filepath.Join(dir, "bucket.json"))
	if err := s.worm.Call("BucketDestroy", guard.NameReq{Name: name, Actor: actor}, nil); err != nil {
		writeFileSync(filepath.Join(dir, "bucket.json"), cfg)
		return err
	}
	b := s.db.NewBatch()
	b.Delete([]byte("b/"+name), nil)
	b.Delete([]byte("s/"+name), nil)
	delete(s.buckets, name)
	return b.Commit(pebble.Sync)
}

// --- files ---

const trailerMagic = "IMMUTI01"

func trailer(v *Version) []byte {
	j, _ := json.Marshal(v)
	j = binary.BigEndian.AppendUint32(j, uint32(len(j)))
	return append(j, trailerMagic...)
}

func readTrailer(p string) (*Version, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var tail [12]byte
	if st.Size() < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	if _, err := f.ReadAt(tail[:], st.Size()-12); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(tail[:4]))
	if string(tail[4:]) != trailerMagic || n > st.Size()-12 {
		return nil, errors.New("no trailer")
	}
	b := make([]byte, n)
	if _, err := f.ReadAt(b, st.Size()-12-n); err != nil {
		return nil, err
	}
	var v Version
	return &v, json.Unmarshal(b, &v)
}

func (s *Store) path(bucket, rel string) string { return filepath.Join(s.root, bucket, rel) }

// create opens a new file and creates its fan-out directory when necessary.
func (s *Store) create(bucket, rel string) (*os.File, error) {
	p := s.path(bucket, rel)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o640)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return nil, err
		}
		return os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o640)
	}
	return f, err
}

func isFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 1<<20); return &b }}

func copyBuf(w io.Writer, r io.Reader) (int64, error) {
	b := bufPool.Get().(*[]byte)
	defer bufPool.Put(b)
	return io.CopyBuffer(struct{ io.Writer }{w}, struct{ io.Reader }{r}, *b)
}

func (s *Store) rel(bucket string, v *Version) []string {
	out := []string{}
	for _, p := range v.Parts {
		out = append(out, bucket+"/"+p.File)
	}
	return append(out, bucket+"/"+verFile(v.ID))
}

// Put stores one version. finish is called after the last byte was read and
// validates digests and fills in the ETag; an error discards the data.
func (s *Store) Put(b Bucket, v *Version, body io.Reader, finish func(size int64) error) error {
	v.ID, v.Time, v.Null = newID(time.Now()), time.Now().UTC(), b.Versioning != "Enabled"
	if err := s.db.Set(intentKey(b.Name, v.ID), nil, pebble.NoSync); err != nil {
		return err
	}
	f, err := s.create(b.Name, verFile(v.ID))
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		f.Close()
		if !keep && os.Remove(f.Name()) == nil {
			s.db.Delete(intentKey(b.Name, v.ID), pebble.NoSync)
		}
	}()
	if body != nil {
		if v.Size, err = copyBuf(f, body); err != nil {
			return err
		}
	}
	if finish != nil {
		if err := finish(v.Size); err != nil {
			return err
		}
	}
	if _, err := f.Write(trailer(v)); err != nil {
		return err
	}
	// ZFS reports a full pool or quota at write time, other errors on close.
	if err := f.Sync(); err != nil {
		return err
	}
	if err := s.commit(b, v, nil); err != nil {
		if guard.IsCode(err, guard.CodeInternal) {
			keep = !unsealed(f.Name()) // else recover() decides at the next start
		}
		return err
	}
	keep = true
	return nil
}

// commit seals the files and then makes the version visible.
func (s *Store) commit(b Bucket, v *Version, extra func(*pebble.Batch)) error {
	if err := s.sealVersion(b, v); err != nil {
		return err
	}
	unlock := s.lock(b.Name, v.Key)
	defer unlock()
	return s.index(b, v, extra)
}

func (s *Store) sealVersion(b Bucket, v *Version) error {
	return s.worm.Call("Seal", guard.SealReq{Paths: s.rel(b.Name, v), Retention: v.Retention}, nil)
}

// index records a sealed version; the caller holds the lock of its key.
func (s *Store) index(b Bucket, v *Version, extra func(*pebble.Batch)) error {
	batch := s.db.NewBatch()
	j, _ := json.Marshal(v)
	batch.Set(objKey(b.Name, v), j, nil)
	batch.Delete(intentKey(b.Name, v.ID), nil)
	objs, size := int64(1), v.Size
	var old []*Version
	if v.Null {
		// A null version replaces the previous null version.
		if err := s.versions(b.Name, v.Key, func(o *Version) bool {
			if o.Null {
				old = append(old, o)
			}
			return true
		}); err != nil {
			return err
		}
		for _, o := range old {
			batch.Delete(objKey(b.Name, o), nil)
			objs--
			size -= o.Size
		}
	}
	batch.Merge([]byte("s/"+b.Name), encStats(objs, size), nil)
	if extra != nil {
		extra(batch)
	}
	if err := batch.Commit(pebble.Sync); err != nil {
		return err
	}
	for _, o := range old {
		s.worm.Call("Remove", guard.RemoveReq{Paths: s.rel(b.Name, o), Actor: v.Owner}, nil)
	}
	return nil
}

// versions calls fn for each version of key, newest first.
func (s *Store) versions(bucket, key string, fn func(*Version) bool) error {
	stop := errors.New("stop")
	err := s.scan(objPrefix(bucket, key), func(_, val []byte) error {
		v := &Version{}
		if err := json.Unmarshal(val, v); err != nil {
			return err
		}
		if !fn(v) {
			return stop
		}
		return nil
	})
	if err == stop {
		return nil
	}
	return err
}

// Get returns the latest version, or the one named by id.
func (s *Store) Get(bucket, key, id string) (*Version, error) {
	if id != "" && id != "null" {
		if !validID(id) {
			return nil, ErrNoVersion
		}
		val, c, err := s.db.Get(objKey(bucket, &Version{Key: key, ID: id}))
		if errors.Is(err, pebble.ErrNotFound) {
			return nil, ErrNoVersion
		}
		if err != nil {
			return nil, err
		}
		defer c.Close()
		v := &Version{}
		return v, json.Unmarshal(val, v)
	}
	var res *Version
	err := s.versions(bucket, key, func(v *Version) bool {
		if id == "" || v.Null {
			res = v
			return false
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		if id == "" {
			return nil, ErrNoKey
		}
		return nil, ErrNoVersion
	}
	return res, nil
}

// Delete implements S3 semantics: without id a delete marker is written (or the
// null version removed on unversioned buckets), with id that version is purged.
func (s *Store) Delete(b Bucket, key, id, actor string) (*Version, error) {
	if id == "" && b.Versioning != "" {
		m := &Version{Key: key, DeleteMarker: true, Owner: actor}
		return m, s.Put(b, m, nil, nil)
	}
	if id == "" {
		id = "null"
	}
	unlock := s.lock(b.Name, key)
	defer unlock()
	v, err := s.Get(b.Name, key, id)
	if err != nil {
		return nil, err
	}
	return v, s.purge(b, v, actor)
}

// purge removes one version for good; the caller holds the lock of its key.
func (s *Store) purge(b Bucket, v *Version, actor string) error {
	// The guard decides; the index is only updated after it agreed.
	if err := s.worm.Call("Remove", guard.RemoveReq{Paths: s.rel(b.Name, v), Actor: actor}, nil); err != nil {
		return err
	}
	batch := s.db.NewBatch()
	batch.Delete(objKey(b.Name, v), nil)
	batch.Merge([]byte("s/"+b.Name), encStats(-1, -v.Size), nil)
	return batch.Commit(pebble.Sync)
}

// Cleanup purges versions that were replaced or deleted more than KeepDays ago
// and whose lock is over, for programs that never purge old versions.
func (s *Store) Cleanup(ctx context.Context, b Bucket, now time.Time) (n int, size int64, err error) {
	if b.KeepDays < 1 || b.Versioning != "Enabled" {
		return 0, 0, nil
	}
	limit := now.AddDate(0, 0, -b.KeepDays)
	after := ""
	for ctx.Err() == nil {
		// Short scans, so that no iterator stays open during the deletions.
		keys, last, err := s.staleKeys(b.Name, after, limit)
		if err != nil {
			return n, size, err
		}
		for _, k := range keys {
			if ctx.Err() != nil {
				return n, size, nil
			}
			kn, ks, err := s.cleanKey(b, k, limit, now)
			n, size = n+kn, size+ks
			if err != nil {
				return n, size, err
			}
		}
		if last == "" {
			break
		}
		after = last
	}
	return n, size, nil
}

// staleKeys looks at up to 20000 index entries behind key after and returns
// the keys that may have something to purge. last is empty at the end.
func (s *Store) staleKeys(bucket, after string, limit time.Time) (keys []string, last string, err error) {
	base := "o/" + bucket + "\x00"
	lower := []byte(base)
	if after != "" {
		lower = []byte(base + after + "\x01")
	}
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper([]byte(base))})
	if err != nil {
		return nil, "", err
	}
	defer it.Close()
	cur, seen, first, hit := "", 0, true, false
	for ok := it.First(); ok; ok = it.Next() {
		v := &Version{}
		if err := json.Unmarshal(it.Value(), v); err != nil {
			return nil, "", err
		}
		if first || v.Key != cur {
			if seen >= 20000 {
				return keys, cur, nil
			}
			cur, first, hit = v.Key, false, false
			if !v.DeleteMarker {
				seen++
				continue
			}
		}
		// Here v is an old version, or a marker in front.
		if !hit && v.Time.Before(limit) {
			keys, hit = append(keys, v.Key), true
		}
		seen++
	}
	return keys, "", it.Error()
}

func (s *Store) cleanKey(b Bucket, key string, limit, now time.Time) (n int, size int64, err error) {
	unlock := s.lock(b.Name, key)
	defer unlock()
	var vs []*Version
	if err := s.versions(b.Name, key, func(v *Version) bool { vs = append(vs, v); return true }); err != nil {
		return 0, 0, err
	}
	left := len(vs)
	drop := func(v *Version) error {
		if v.Retention.Hold || v.Retention.Until.After(now) {
			return nil
		}
		if err := s.purge(b, v, "system"); err != nil {
			if guard.IsCode(err, guard.CodeLocked) {
				return nil // the guard knows better than the index
			}
			return err
		}
		n, size, left = n+1, size+v.Size, left-1
		return nil
	}
	for i := len(vs) - 1; i > 0; i-- { // oldest first
		if vs[i-1].Time.Before(limit) { // replaced at that time
			if err := drop(vs[i]); err != nil {
				return n, size, err
			}
		}
	}
	// A marker in front of nothing hides nothing.
	if left == 1 && vs[0].DeleteMarker && vs[0].Time.Before(limit) {
		err = drop(vs[0])
	}
	return n, size, err
}

func (s *Store) update(b Bucket, key, id string, fn func(*Version) error) error {
	unlock := s.lock(b.Name, key)
	defer unlock()
	v, err := s.Get(b.Name, key, id)
	if err != nil {
		return err
	}
	if v.DeleteMarker {
		return ErrNoKey
	}
	if err := fn(v); err != nil {
		return err
	}
	j, _ := json.Marshal(v)
	return s.db.Set(objKey(b.Name, v), j, pebble.Sync)
}

func (s *Store) SetRetention(b Bucket, key, id string, r guard.Retention) error {
	return s.update(b, key, id, func(v *Version) error {
		r.Hold = v.Retention.Hold
		if err := s.worm.Call("Extend", guard.SealReq{Paths: s.rel(b.Name, v), Retention: r}, nil); err != nil {
			return err
		}
		v.Retention = r
		return nil
	})
}

func (s *Store) SetHold(b Bucket, key, id string, on bool) error {
	return s.update(b, key, id, func(v *Version) error {
		if err := s.worm.Call("Hold", guard.HoldReq{Paths: s.rel(b.Name, v), Hold: on}, nil); err != nil {
			return err
		}
		v.Retention.Hold = on
		return nil
	})
}

func (s *Store) SetTags(b Bucket, key, id, tags string) error {
	return s.update(b, key, id, func(v *Version) error { v.Tags = tags; return nil })
}

// Open returns a reader for the byte range [off, off+n).
func (s *Store) Open(bucket string, v *Version, off, n int64) (io.ReadCloser, error) {
	if len(v.Parts) == 0 {
		f, err := os.Open(s.path(bucket, verFile(v.ID)))
		if err != nil {
			return nil, err
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			f.Close()
			return nil, err
		}
		return &fileRange{io.LimitedReader{R: f, N: n}, f}, nil
	}
	return &partReader{s: s, bucket: bucket, parts: v.Parts, off: off, n: n}, nil
}

type fileRange struct {
	io.LimitedReader
	f *os.File
}

func (r *fileRange) Close() error { return r.f.Close() }

type partReader struct {
	s      *Store
	bucket string
	parts  []Part
	off, n int64
	cur    *fileRange
}

func (p *partReader) Read(b []byte) (int, error) {
	for {
		if p.n <= 0 {
			return 0, io.EOF
		}
		if p.cur == nil {
			for len(p.parts) > 0 && p.off >= p.parts[0].Size {
				p.off -= p.parts[0].Size
				p.parts = p.parts[1:]
			}
			if len(p.parts) == 0 {
				return 0, io.ErrUnexpectedEOF
			}
			f, err := os.Open(p.s.path(p.bucket, p.parts[0].File))
			if err != nil {
				return 0, err
			}
			if _, err := f.Seek(p.off, io.SeekStart); err != nil {
				f.Close()
				return 0, err
			}
			p.cur = &fileRange{io.LimitedReader{R: f, N: p.parts[0].Size - p.off}, f}
		}
		if int64(len(b)) > p.n {
			b = b[:p.n]
		}
		k, err := p.cur.Read(b)
		p.n -= int64(k)
		p.off += int64(k)
		if err == io.EOF {
			short := p.cur.N > 0
			p.cur.Close()
			p.cur = nil
			if short {
				return k, io.ErrUnexpectedEOF
			}
			err = nil
			if k == 0 {
				continue
			}
		}
		return k, err
	}
}

func (p *partReader) Close() error {
	if p.cur != nil {
		return p.cur.Close()
	}
	return nil
}

// --- multipart ---

func (s *Store) CreateUpload(bucket string, u *Upload) error {
	u.ID, u.Time = newID(time.Now()), time.Now().UTC()
	j, _ := json.Marshal(u)
	return s.db.Set(upKey(bucket, u.Key, u.ID), j, pebble.Sync)
}

func (s *Store) Upload(bucket, key, id string) (*Upload, error) {
	if !validID(id) {
		return nil, ErrNoUpload
	}
	val, c, err := s.db.Get(upKey(bucket, key, id))
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, ErrNoUpload
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	u := &Upload{}
	return u, json.Unmarshal(val, u)
}

func (s *Store) PutPart(bucket string, u *Upload, p *Part, body io.Reader, finish func(int64) error) error {
	p.File = filepath.Join("p", u.ID[29:], fmt.Sprintf("%s.%05d.%s", u.ID, p.Num, newID(time.Now())[16:]))
	f, err := s.create(bucket, p.File)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(f.Name())
		}
	}()
	if p.Size, err = copyBuf(f, body); err != nil {
		return err
	}
	if err := finish(p.Size); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	unlock := s.lockUpload(u.ID)
	defer unlock()
	if _, err := s.Upload(bucket, u.Key, u.ID); err != nil {
		return err // aborted or completed meanwhile
	}
	old, _ := s.part(u.ID, p.Num)
	p.Time = time.Now().UTC()
	j, _ := json.Marshal(p)
	if err := s.db.Set(partKey(u.ID, p.Num), j, pebble.Sync); err != nil {
		return err
	}
	ok = true
	if old != nil {
		os.Remove(s.path(bucket, old.File))
	}
	return nil
}

func (s *Store) part(id string, n int) (*Part, error) {
	val, c, err := s.db.Get(partKey(id, n))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p := &Part{}
	return p, json.Unmarshal(val, p)
}

func (s *Store) Parts(id string) ([]Part, error) {
	out := []Part{}
	return out, s.scan([]byte("p/"+id+"\x00"), func(_, v []byte) error {
		var p Part
		if err := json.Unmarshal(v, &p); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
}

// Complete turns the selected parts into a version. The caller holds no locks
// and has validated v.Parts against Parts().
func (s *Store) Complete(b Bucket, u *Upload, v *Version) error {
	unlock := s.lockUpload(u.ID)
	defer unlock()
	if _, err := s.Upload(b.Name, u.Key, u.ID); err != nil {
		return err
	}
	all, err := s.Parts(u.ID)
	if err != nil {
		return err
	}
	v.ID, v.Time, v.Null = newID(time.Now()), time.Now().UTC(), b.Versioning != "Enabled"
	if err := s.db.Set(intentKey(b.Name, v.ID), nil, pebble.NoSync); err != nil {
		return err
	}
	f, err := s.create(b.Name, verFile(v.ID))
	if err != nil {
		return err
	}
	_, err = f.Write(trailer(v))
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	if err := s.sealVersion(b, v); err != nil {
		if unsealed(f.Name()) {
			os.Remove(f.Name())
		}
		return err
	}
	defer s.lock(b.Name, v.Key)()
	if err := s.index(b, v, s.dropUpload(b.Name, v)); err != nil {
		return err
	}
	used := map[string]bool{}
	for _, p := range v.Parts {
		used[p.File] = true
	}
	for _, p := range all {
		if !used[p.File] {
			os.Remove(s.path(b.Name, p.File))
		}
	}
	return nil
}

func (s *Store) Abort(bucket string, u *Upload) error {
	unlock := s.lockUpload(u.ID)
	defer unlock()
	parts, err := s.Parts(u.ID)
	if err != nil {
		return err
	}
	batch := s.db.NewBatch()
	batch.Delete(upKey(bucket, u.Key, u.ID), nil)
	for _, p := range parts {
		batch.Delete(partKey(u.ID, p.Num), nil)
	}
	if err := batch.Commit(pebble.Sync); err != nil {
		return err
	}
	for _, p := range parts {
		os.Remove(s.path(bucket, p.File))
	}
	return nil
}

// ExpireUploads drops multipart uploads nobody finished.
func (s *Store) ExpireUploads(age time.Duration) {
	for _, b := range s.Buckets() {
		var old []*Upload
		s.scan([]byte("u/"+b.Name+"\x00"), func(_, v []byte) error {
			u := &Upload{}
			if json.Unmarshal(v, u) == nil && time.Since(u.Time) > age {
				old = append(old, u)
			}
			return nil
		})
		for _, u := range old {
			s.Abort(b.Name, u)
		}
	}
}

// --- listing ---

type ListEntry struct {
	Version  *Version
	Prefix   string // set for common prefixes
	IsLatest bool
}

type ListQuery struct {
	Prefix, Delimiter string
	After             string // key marker, exclusive
	AfterID           string // internal version marker, exclusive; needs After
	Max               int
	Versions          bool
}

// List returns entries in key order. more tells whether the listing continues;
// the next marker is derived from the last entry.
func (s *Store) List(bucket string, q ListQuery) (out []ListEntry, more bool, err error) {
	base := "o/" + bucket + "\x00"
	lower := []byte(base + q.Prefix)
	it, err := s.db.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper(lower)})
	if err != nil {
		return nil, false, err
	}
	defer it.Close()
	lastKey, haveKey := "", false
	ok := false
	switch {
	case q.After == "" || base+q.After < string(lower):
		ok = it.First()
	case q.AfterID != "":
		ok = it.SeekGE([]byte(base + q.After + "\x00" + q.AfterID + "\x00"))
		// Later entries of the same key are not the latest version.
		if ok && bytes.HasPrefix(it.Key(), []byte(base+q.After+"\x00")) {
			lastKey, haveKey = q.After, true
		}
	case q.Delimiter != "" && strings.HasSuffix(q.After, q.Delimiter) && strings.HasPrefix(q.After, q.Prefix):
		ok = it.SeekGE(upper([]byte(base + q.After))) // marker was a common prefix
	default:
		ok = it.SeekGE([]byte(base + q.After + "\x01"))
	}
	for ok {
		raw := string(it.Key()[len(base):])
		i := strings.LastIndexByte(raw, 0)
		if i < 0 {
			return nil, false, errors.New("index damaged")
		}
		key := raw[:i]
		if q.Delimiter != "" {
			if d := strings.Index(key[len(q.Prefix):], q.Delimiter); d >= 0 {
				cp := key[:len(q.Prefix)+d+len(q.Delimiter)]
				if !q.Versions {
					// A prefix that holds only deleted objects must not appear.
					live, next, err := s.anyLive(it, base, cp)
					if err != nil {
						return nil, false, err
					}
					if !live {
						ok = next
						continue
					}
				}
				if len(out) >= q.Max {
					return out, true, nil
				}
				out = append(out, ListEntry{Prefix: cp})
				ok = it.SeekGE(upper([]byte(base + cp)))
				continue
			}
		}
		v := &Version{}
		if err := json.Unmarshal(it.Value(), v); err != nil {
			return nil, false, err
		}
		latest := !haveKey || lastKey != key
		lastKey, haveKey = key, true
		if !q.Versions {
			if !v.DeleteMarker {
				if len(out) >= q.Max {
					return out, true, nil
				}
				out = append(out, ListEntry{Version: v, IsLatest: true})
			}
			ok = it.SeekGE([]byte(base + key + "\x01"))
			continue
		}
		if len(out) >= q.Max {
			return out, true, nil
		}
		out = append(out, ListEntry{Version: v, IsLatest: latest})
		ok = it.Next()
	}
	return out, false, it.Error()
}

// anyLive reports whether an undeleted object exists below prefix cp. When none
// does, the iterator is left behind the prefix.
func (s *Store) anyLive(it *pebble.Iterator, base, cp string) (live, next bool, err error) {
	p := []byte(base + cp)
	for ok := true; ok; {
		if !bytes.HasPrefix(it.Key(), p) {
			return false, true, nil
		}
		v := &Version{}
		if err := json.Unmarshal(it.Value(), v); err != nil {
			return false, false, err
		}
		if !v.DeleteMarker {
			return true, true, nil
		}
		ok = it.SeekGE([]byte(base + v.Key + "\x01"))
	}
	return false, false, it.Error()
}

func (s *Store) Uploads(bucket, prefix string, max int) ([]Upload, error) {
	out := []Upload{}
	stop := errors.New("stop")
	err := s.scan([]byte("u/"+bucket+"\x00"+prefix), func(_, v []byte) error {
		if len(out) >= max {
			return stop
		}
		var u Upload
		if err := json.Unmarshal(v, &u); err != nil {
			return err
		}
		out = append(out, u)
		return nil
	})
	if err == stop {
		err = nil
	}
	return out, err
}

// --- rebuild ---

// rebuild recreates the index from the object files. Retention comes from the
// guard, because the trailer only knows the state at upload time.
func (s *Store) rebuild() error {
	es, err := os.ReadDir(s.root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range es {
		if !e.IsDir() || !guard.ValidName(e.Name()) {
			continue
		}
		name := e.Name()
		b := Bucket{Name: name, Versioning: "Enabled", ObjectLock: true, Created: time.Now().UTC()}
		if j, err := os.ReadFile(filepath.Join(s.root, name, "bucket.json")); err == nil {
			json.Unmarshal(j, &b)
			b.Name = name
		}
		j, _ := json.Marshal(b)
		if err := s.db.Set([]byte("b/"+name), j, pebble.NoSync); err != nil {
			return err
		}
		nulls := map[string]*Version{}
		var objs, size int64
		err := filepath.WalkDir(filepath.Join(s.root, name, "v"), func(p string, d os.DirEntry, err error) error {
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil || d.IsDir() {
				return err
			}
			if unsealed(p) {
				os.Remove(p) // interrupted upload, never acknowledged
				return nil
			}
			v, err := readTrailer(p)
			if err != nil || v.ID != filepath.Base(p) {
				return nil
			}
			var r guard.InspectResp
			if err := s.worm.Call("Inspect", guard.SealReq{Paths: []string{name + "/" + verFile(v.ID)}}, &r); err != nil {
				return err
			}
			v.Retention = r.Retentions[0]
			if v.Null {
				if o := nulls[v.Key]; o != nil && o.ID < v.ID {
					return nil // o is newer
				} else if o != nil {
					s.db.Delete(objKey(name, o), pebble.NoSync)
					objs--
					size -= o.Size
				}
				nulls[v.Key] = v
			}
			objs++
			size += v.Size
			j, _ := json.Marshal(v)
			return s.db.Set(objKey(name, v), j, pebble.NoSync)
		})
		if err != nil {
			return err
		}
		// Open multipart uploads were only in the lost index.
		filepath.WalkDir(filepath.Join(s.root, name, "p"), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && unsealed(p) {
				os.Remove(p)
			}
			return nil
		})
		if err := s.db.Merge([]byte("s/"+name), encStats(objs, size), pebble.NoSync); err != nil {
			return err
		}
	}
	return nil
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
