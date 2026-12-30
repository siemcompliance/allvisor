package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/smithy-go"
	_ "github.com/rclone/rclone/backend/local" // the disk cache
	"github.com/rclone/rclone/backend/s3"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/fs/rc"
	"github.com/rclone/rclone/vfs"
	"github.com/rclone/rclone/vfs/vfscache/writeback"
	"github.com/rclone/rclone/vfs/vfscommon"
	"github.com/willscott/go-nfs"
)

// Bucket is what is needed to reach the bucket. The keys live on this VM's disk and do not leave it.
type Bucket struct {
	Provider   string `json:"provider"`
	Address    string `json:"address"`
	Region     string `json:"region"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix"`
	KeyID      string `json:"key_id"`
	Secret     string `json:"password"`
	PathStyle  bool   `json:"path"` // bucket in the path and not in the server name
	CA         string `json:"ca_pem"`
	ReadOnly   bool   `json:"read_only"`
	UploadWait int    `json:"wait"`
}

func (b *Bucket) root() string { return strings.Trim(b.Bucket+"/"+strings.Trim(b.Prefix, "/"), "/") }

func (b *Bucket) open(ctx context.Context, root string) (fs.Fs, error) {
	m := configmap.Simple{
		"type": "s3", "provider": b.Provider, "access_key_id": b.KeyID, "secret_access_key": b.Secret,
		"region": b.Region, "endpoint": b.Address, "force_path_style": fmt.Sprint(b.PathStyle), "env_auth": "false",
		"no_check_bucket": "true", "chunk_size": "16Mi", "upload_concurrency": "3", "directory_markers": "true",
	}
	if b.Provider == "AWS" {
		delete(m, "endpoint")
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	i, err := fs.Find("s3")
	if err != nil {
		return nil, err
	}
	f, err := s3.NewFs(ctx, "bucket", root, fs.ConfigMap("", i.Options, "bucket", m))
	if errors.Is(err, fs.ErrorIsFile) {
		return nil, errors.New("that bucket folder is a file")
	}
	return f, err
}

func authorities(pem string) error {
	c := fs.GetConfig(context.Background())
	// With S3 down, a host cannot wait for minutes: the upload queue already retries what is pending
	c.LowLevelRetries, c.ConnectTimeout, c.Timeout = 3, fs.Duration(8*time.Second), fs.Duration(time.Minute)
	c.CaCert = nil
	if pem == "" {
		return nil
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {
		return errors.New("the authority's certificate is not a valid PEM")
	}
	f := filepath.Join(os.TempDir(), "ca.pem")
	if err := os.WriteFile(f, []byte(pem), 0o600); err != nil {
		return err
	}
	c.CaCert = []string{f}
	return nil
}

var secrets = regexp.MustCompile(`(?i)(AWSAccessKeyId|Signature|Credential)=[^&\s"]+`)

// reason translates the common S3 failures. It never repeats the key.
func reason(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "InvalidAccessKeyId":
			return "The S3 does not know that access key."
		case "SignatureDoesNotMatch":
			return "The secret key does not match that access key."
		case "AccessDenied", "Forbidden", "AllAccessDisabled":
			return "That key has no permission for this on the bucket."
		case "NoSuchBucket", "NotFound":
			return "That bucket does not exist or that key does not see it."
		case "RequestTimeTooSkewed":
			return "The gateway's time does not match the S3's."
		case "PermanentRedirect", "AuthorizationHeaderMalformed", "IllegalLocationConstraintException":
			return "The bucket is in another region."
		case "QuotaExceeded", "XMinioStorageFull":
			return "The S3 is out of space."
		}
	}
	var ca x509.UnknownAuthorityError
	if errors.As(err, &ca) {
		return "The S3 certificate is not signed by a known authority. If it is your own, paste its authority's certificate."
	}
	var nam x509.HostnameError
	if errors.As(err, &nam) {
		return "The S3 certificate belongs to another name."
	}
	t := secrets.ReplaceAllString(err.Error(), "$1=…")
	switch {
	case strings.Contains(t, "no such host"), strings.Contains(t, "server misbehaving"):
		return "The gateway cannot find the S3 address. Check the address and the DNS."
	case strings.Contains(t, "connection refused"), strings.Contains(t, "no route"), strings.Contains(t, "i/o timeout"), strings.Contains(t, "deadline exceeded"), strings.Contains(t, "network is unreachable"):
		return "The gateway cannot reach the S3. Check the network and the VM's way out to the internet."
	case strings.Contains(t, "StatusCode: 403"):
		return "That key has no permission for this on the bucket."
	case strings.Contains(t, "StatusCode: 404"):
		return "That bucket does not exist or that key does not see it."
	case strings.Contains(t, "StatusCode: 301"):
		return "The bucket is in another region."
	}
	if len(t) > 300 {
		t = t[:300] + "…"
	}
	return "The S3 answered: " + t
}

// test writes, reads and deletes a small file with that configuration.
func (b *Bucket) test(ctx context.Context) (warnings []string, err error) {
	ctx, finish := context.WithTimeout(ctx, 40*time.Second)
	defer finish()
	ctx, c := fs.AddConfig(ctx)
	c.LowLevelRetries = 2
	f, err := b.open(ctx, b.root())
	if err != nil {
		return nil, err
	}
	if _, err = f.List(ctx, ""); err != nil && !errors.Is(err, fs.ErrorDirNotFound) {
		return nil, fmt.Errorf("listing: %w", err)
	}
	if !b.ReadOnly {
		r := make([]byte, 6)
		rand.Read(r)
		n, datum := ".panel-trial-"+hex.EncodeToString(r), []byte("panel test")
		o, err := f.Put(ctx, bytes.NewReader(datum), object.NewStaticObjectInfo(n, time.Now(), int64(len(datum)), true, nil, nil))
		if err != nil {
			return nil, fmt.Errorf("writing: %w", err)
		}
		rc, err := o.Open(ctx)
		if err == nil {
			var l []byte
			l, err = io.ReadAll(rc)
			rc.Close()
			if err == nil && !bytes.Equal(l, datum) {
				err = errors.New("what was read is not what was written")
			}
		}
		if e := o.Remove(ctx); e != nil {
			return nil, fmt.Errorf("deleting: %w", e)
		}
		if err != nil {
			return nil, fmt.Errorf("reading: %w", err)
		}
	}
	// A key that sees other buckets can do more than this VM needs
	if t, err := b.open(ctx, ""); err == nil {
		if l, err := t.List(ctx, ""); err == nil && len(l) > 1 {
			warnings = append(warnings, fmt.Sprintf("This key sees %d buckets. It is safer to create one limited to this bucket.", len(l)))
		}
	}
	if strings.HasPrefix(b.Address, "http://") {
		warnings = append(warnings, "The address is http: data travels unencrypted.")
	}
	return warnings, nil
}

// ---------- cache and service ----------

type store struct {
	mu      sync.Mutex
	want    *Bucket // the last configuration requested
	b       *Bucket
	f       fs.Fs
	v       *vfs.VFS
	srv     *nfs.Server
	ix      *index
	failure string // last failure with the S3
	since   time.Time
	good    time.Time
	hosts   *allowed
	firm    struct {
		sync.Mutex
		asked atomic.Uint64
		done  uint64
		err   error
	}
	recent struct {
		sync.Mutex
		m map[string]time.Time
	}
	usage struct {
		sync.Mutex
		t           time.Time
		total, free uint64
	}
}

const standby = 50 // one part in 50 of the disk is never filled

func statfs() (total, free uint64) {
	var s syscall.Statfs_t
	if syscall.Statfs(data, &s) != nil {
		return 0, 0
	}
	return s.Blocks * uint64(s.Bsize), s.Bavail * uint64(s.Bsize)
}

func (a *store) space() (total, free uint64) {
	a.usage.Lock()
	defer a.usage.Unlock()
	if time.Since(a.usage.t) < 5*time.Second {
		return a.usage.total, a.usage.free
	}
	t, l := statfs()
	// What is already in the bucket can be dropped from here: only what is waiting to upload counts
	_, p := a.pending()
	_ = l
	o := t/standby + p
	total, free = t, 0
	if o < t {
		free = t - o
	}
	a.usage.t, a.usage.total, a.usage.free = time.Now(), total, free
	return
}

func (a *store) pending() (n int, bytes uint64) {
	for _, q := range queue() {
		n++
		bytes += uint64(max(q.Size, 0))
	}
	return
}

func queue() []writeback.QueueInfo {
	c := rc.Calls.Get("vfs/queue")
	if c == nil {
		return nil
	}
	r, err := c.Fn(context.Background(), rc.Params{})
	if err != nil {
		return nil
	}
	l, _ := r["queue"].([]writeback.QueueInfo)
	return l
}

func (a *store) start(b *Bucket) error {
	if err := authorities(b.CA); err != nil {
		return err
	}
	ctx := context.Background()
	f, err := b.open(ctx, b.root())
	if err != nil {
		return err
	}
	// Without S3 it is not published: to resume a half-changed file, its state in the bucket must be known.
	if err := heartbeat(f); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.want != b { // something else was requested meanwhile
		return nil
	}
	a.stop()
	if a.ix == nil {
		if a.ix, err = openIndex(filepath.Join(data, "index.db")); err != nil {
			return err
		}
		go func() {
			for range time.Tick(time.Second) {
				if err := a.ix.save(); err != nil {
					log.Printf("index: %v", err)
				}
			}
		}()
	}
	if err := config.SetCacheDir(filepath.Join(data, "cache")); err != nil {
		return err
	}
	t, _ := statfs()
	o := vfscommon.Opt
	o.CacheMode = vfscommon.CacheModeFull
	o.CacheMaxAge = fs.Duration(90 * 24 * time.Hour)
	o.CacheMinFreeSpace = fs.SizeSuffix(t / 10)
	o.CachePollInterval = fs.Duration(10 * time.Second)
	o.WriteBack = fs.Duration(time.Duration(max(b.UploadWait, 5)) * time.Second)
	o.DirCacheTime = fs.Duration(10 * 365 * 24 * time.Hour) // refresh renews it, only when the S3 answers
	o.PollInterval = 0
	o.ReadOnly = b.ReadOnly
	o.NoModTime = false
	o.UID, o.GID, o.Umask = 0, 0, 0
	o.DirPerms, o.FilePerms = 0o777, 0o666
	o.Init(ctx)
	a.b, a.f, a.v = b, f, vfs.New(ctx, f, &o)
	if a.v.Opt.CacheMode != vfscommon.CacheModeFull { // rclone would go on without a cache; that is no good here
		return errors.New("the disk cache could not be prepared")
	}
	l, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ip, nfsPort))
	if err != nil {
		return err
	}
	a.srv = &nfs.Server{Handler: &handler{&disk{a.v, a.ix, a}, a}, ConcurrentHandlers: 8, EnabledNFSVersions: []uint32{3}}
	go func(s *nfs.Server) {
		if err := s.Serve(filtered{l, a.hosts}); !errors.Is(err, nfs.ErrServerClosed) {
			log.Printf("NFS: %v", err)
			die("the NFS server has stopped")
		}
	}(a.srv)
	a.failure, a.good, a.since = "", time.Now(), time.Time{}
	a.v.ReadDir("")
	log.Printf("published %s:%s", ip, folder)
	return nil
}

// keep insists until it starts: when power comes back, the internet may take longer than this VM.
func (a *store) keep(b *Bucket) {
	for i := 0; ; i++ {
		setClock(b)
		err := a.start(b)
		a.mu.Lock()
		if err == nil || a.want != b {
			a.mu.Unlock()
			return
		}
		a.noteFailure(err)
		a.mu.Unlock()
		time.Sleep(time.Duration(min(5+i*5, 30)) * time.Second)
	}
}

func (a *store) noteFailure(err error) {
	a.failure = reason(err)
	if a.since.IsZero() {
		a.since = time.Now()
	}
}

func (a *store) request(b *Bucket) { a.mu.Lock(); a.want = b; a.mu.Unlock() }

// heartbeat asks for a file that does not exist: if the S3 answers that it is not there, it is reachable and the key is valid.
func heartbeat(f fs.Fs) error {
	ctx, finish := context.WithTimeout(context.Background(), 8*time.Second)
	defer finish()
	ctx, c := fs.AddConfig(ctx)
	c.LowLevelRetries = 1
	_, err := f.NewObject(ctx, ".panel-heartbeat")
	if errors.Is(err, fs.ErrorObjectNotFound) {
		return nil
	}
	return err
}

// stop leaves the disk in order. What is pending stays on it and is uploaded on return.
func (a *store) stop() {
	if a.srv != nil {
		ctx, finish := context.WithTimeout(context.Background(), 5*time.Second)
		a.srv.Shutdown(ctx)
		finish()
		a.srv = nil
	}
	if a.v != nil {
		a.v.Shutdown()
		a.v = nil
	}
	if a.ix != nil {
		a.ix.save()
	}
}

// refresh reads the folders in use again, to see whatever was uploaded to the bucket by other means.
// It is done here and not when a host asks: with S3 down, hosts keep seeing the last list instead of waiting.
func (a *store) refresh(v *vfs.VFS) {
	v.FlushDirCache()
	v.ReadDir("")
	a.recent.Lock()
	l := []string{}
	for d, t := range a.recent.m {
		if time.Since(t) > time.Hour || len(l) > 200 {
			delete(a.recent.m, d)
		} else {
			l = append(l, d)
		}
	}
	a.recent.Unlock()
	for _, d := range l {
		v.ReadDir(d)
	}
}

func (a *store) uses(d string) {
	d = strings.Trim(path.Clean("/"+d), "/")
	if d == "" {
		return
	}
	a.recent.Lock()
	if a.recent.m == nil {
		a.recent.m = map[string]time.Time{}
	}
	a.recent.m[d] = time.Now()
	a.recent.Unlock()
}

// watch asks the S3 every so often, to know whether it is reachable even if nobody is copying anything.
func (a *store) watch() {
	latest := time.Now()
	for {
		a.mu.Lock()
		f, v := a.f, a.v
		a.mu.Unlock()
		if f != nil {
			err := heartbeat(f)
			a.mu.Lock()
			if a.f != f || a.srv == nil {
			} else if err == nil {
				a.failure, a.good, a.since = "", time.Now(), time.Time{}
			} else {
				a.noteFailure(err)
			}
			a.mu.Unlock()
			if err == nil && v != nil && time.Since(latest) > 3*time.Minute {
				a.refresh(v)
				latest = time.Now()
			}
		}
		time.Sleep(10 * time.Second)
	}
}

// setClock corrects the clock with the time given by the S3 itself: with more than 15 minutes of error it rejects everything.
func setClock(b *Bucket) {
	u := b.Address
	if u == "" || b.Provider == "AWS" {
		u = "https://s3.amazonaws.com"
	}
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	// The certificate is not checked: with a wrong clock, a good one looks expired. Only the time is used, and within limits.
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Head(u)
	if err != nil {
		return
	}
	r.Body.Close()
	h, err := http.ParseTime(r.Header.Get("Date"))
	if err != nil || h.Year() < 2026 || h.Year() > 2060 {
		return
	}
	if d := time.Since(h); d > time.Minute || d < -time.Minute {
		tv := syscall.NsecToTimeval(h.UnixNano())
		if err := syscall.Settimeofday(&tv); err == nil {
			log.Printf("clock corrected by %s", (-d).Round(time.Second))
		}
	}
}
