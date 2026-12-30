package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"log"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/rclone/rclone/vfs"
	"github.com/willscott/go-nfs"
	"github.com/willscott/go-nfs/file"
	bolt "go.etcd.io/bbolt"
)

// ---------- file identifiers ----------

// Hosts keep each file's identifier for days: it must be the same after the VM restarts,
// and follow the file when it changes name. That is why the in-memory counter rclone uses is not enough.
type index struct {
	mu    sync.Mutex
	one   sync.Mutex // to save one at a time
	db    *bolt.DB
	vol   []byte
	path  map[uint64]string
	id    map[string]uint64
	dirty map[uint64]bool
}

var (
	tray = []byte("ids")
	meta = []byte("meta")
)

func openIndex(f string) (*index, error) {
	db, err := bolt.Open(f, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	x := &index{db: db, path: map[uint64]string{}, id: map[string]uint64{}, dirty: map[uint64]bool{}}
	err = db.Update(func(t *bolt.Tx) error {
		m, err := t.CreateBucketIfNotExists(meta)
		if err != nil {
			return err
		}
		if v := m.Get([]byte("vol")); v != nil {
			x.vol = bytes.Clone(v)
		} else {
			x.vol = make([]byte, 8)
			rand.Read(x.vol)
			if err := m.Put([]byte("vol"), x.vol); err != nil {
				return err
			}
		}
		b, err := t.CreateBucketIfNotExists(tray)
		if err != nil {
			return err
		}
		return b.ForEach(func(k, v []byte) error {
			i := binary.BigEndian.Uint64(k)
			x.path[i], x.id[string(v)] = string(v), i
			return nil
		})
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return x, nil
}

func (x *index) of(p string) uint64 {
	p = strings.Trim(path.Clean("/"+p), "/")
	if p == "" {
		return 1
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if i, ok := x.id[p]; ok {
		return i
	}
	h := sha256.Sum256(append(bytes.Clone(x.vol), p...))
	i := binary.BigEndian.Uint64(h[:])&(1<<62-1) | 2
	for x.path[i] != "" {
		i++
	}
	x.path[i], x.id[p] = p, i
	x.dirty[i] = true
	return i
}

func (x *index) find(i uint64) (string, bool) {
	if i == 1 {
		return "", true
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	p, ok := x.path[i]
	return p, ok
}

func (x *index) forget(p string) {
	p = strings.Trim(path.Clean("/"+p), "/")
	x.mu.Lock()
	defer x.mu.Unlock()
	if i, ok := x.id[p]; ok {
		delete(x.id, p)
		delete(x.path, i)
		x.dirty[i] = true
	}
}

func (x *index) move(of, a string) {
	of, a = strings.Trim(path.Clean("/"+of), "/"), strings.Trim(path.Clean("/"+a), "/")
	x.forget(a)
	x.mu.Lock()
	defer x.mu.Unlock()
	for p, i := range x.id {
		if p == of || strings.HasPrefix(p, of+"/") {
			n := a + p[len(of):]
			delete(x.id, p)
			x.id[n], x.path[i] = i, n
			x.dirty[i] = true
		}
	}
}

func (x *index) save() error {
	x.one.Lock()
	defer x.one.Unlock()
	x.mu.Lock()
	changes := map[uint64]string{}
	for i := range x.dirty {
		changes[i] = x.path[i]
	}
	clear(x.dirty)
	x.mu.Unlock()
	if len(changes) == 0 {
		return nil
	}
	err := x.db.Update(func(t *bolt.Tx) error {
		b := t.Bucket(tray)
		for i, p := range changes {
			k := binary.BigEndian.AppendUint64(nil, i)
			if p == "" {
				if err := b.Delete(k); err != nil {
					return err
				}
			} else if err := b.Put(k, []byte(p)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		x.mu.Lock()
		for i := range changes {
			x.dirty[i] = true
		}
		x.mu.Unlock()
	}
	return err
}

// ---------- file system ----------

type disk struct {
	v  *vfs.VFS
	ix *index
	a  *store
}

func (d *disk) put(fi os.FileInfo, p string) os.FileInfo {
	if n, ok := fi.(vfs.Node); ok {
		n.SetSys(&file.FileInfo{Nlink: 1, Fileid: d.ix.of(p)})
	}
	return fi
}

func (d *disk) Create(n string) (billy.File, error) {
	h, err := d.v.Create(n)
	if err != nil {
		return nil, err
	}
	d.ix.of(n)
	return &cachedFile{h, d, true}, nil
}
func (d *disk) Open(n string) (billy.File, error) { return d.v.Open(n) }
func (d *disk) OpenFile(n string, f int, m os.FileMode) (billy.File, error) {
	h, err := d.v.OpenFile(n, f, m)
	if err != nil {
		return nil, err
	}
	return &cachedFile{h, d, false}, nil
}

// file refuses to write before filling the disk completely: that way the VM can still upload what it has.
// What the host asks to be made durable is secured on close, when rclone has already recorded that it must be uploaded.
type cachedFile struct {
	vfs.Handle
	d    *disk
	firm bool
}

func (a *cachedFile) Write(b []byte) (int, error) {
	if t, l := statfs(); l < t/standby {
		return 0, syscall.ENOSPC
	}
	return a.Handle.Write(b)
}
func (a *cachedFile) Sync() error { a.firm = true; return nil }
func (a *cachedFile) Truncate(n int64) error {
	a.firm = true
	return a.Handle.Truncate(n)
}
func (a *cachedFile) Close() error {
	err := a.Handle.Close()
	if err == nil && a.firm {
		err = a.d.persist()
	}
	return err
}

// secure does not return until everything done survives a power cut. If several ask at once, one pass is enough.
func (d *disk) persist() error {
	a := d.a
	yo := a.firm.asked.Add(1)
	a.firm.Lock()
	defer a.firm.Unlock()
	if a.firm.done >= yo {
		return a.firm.err
	}
	n := a.firm.asked.Load()
	err := d.ix.save()
	if err == nil {
		err = flush()
	}
	a.firm.done, a.firm.err = n, err
	return err
}

func flush() error {
	h, err := os.Open(data)
	if err != nil {
		return err
	}
	defer h.Close()
	return unix.Syncfs(int(h.Fd()))
}

func (d *disk) Stat(n string) (os.FileInfo, error) {
	d.a.uses(path.Dir(n))
	fi, err := d.v.Stat(n)
	if err != nil {
		return nil, err
	}
	return d.put(fi, n), nil
}
func (d *disk) Lstat(n string) (os.FileInfo, error) { return d.Stat(n) }
func (d *disk) Rename(a, b string) error {
	if err := d.v.Rename(a, b); err != nil {
		return err
	}
	d.ix.move(a, b)
	return d.persist()
}
func (d *disk) Remove(n string) error {
	if err := d.v.Remove(n); err != nil {
		return err
	}
	d.ix.forget(n)
	return d.persist()
}
func (d *disk) Join(e ...string) string { return path.Join(e...) }
func (d *disk) TempFile(string, string) (billy.File, error) {
	return nil, os.ErrInvalid
}
func (d *disk) ReadDir(p string) ([]os.FileInfo, error) {
	d.a.uses(p)
	l, err := d.v.ReadDir(p)
	if err != nil {
		return nil, err
	}
	for _, fi := range l {
		d.put(fi, path.Join(p, fi.Name()))
	}
	return l, nil
}
func (d *disk) MkdirAll(n string, m os.FileMode) error {
	if err := d.v.MkdirAll(n, m); err != nil {
		return err
	}
	d.ix.of(n)
	return d.persist()
}
func (d *disk) Symlink(string, string) error            { return os.ErrInvalid }
func (d *disk) Readlink(string) (string, error)         { return "", os.ErrInvalid }
func (d *disk) Chroot(string) (billy.Filesystem, error) { return nil, os.ErrInvalid }
func (d *disk) Root() string                            { return "/" }
func (d *disk) Capabilities() billy.Capability {
	c := billy.ReadCapability | billy.SeekCapability
	if !d.v.Opt.ReadOnly {
		c |= billy.WriteCapability | billy.ReadAndWriteCapability | billy.TruncateCapability
	}
	return c
}

// Owner and permissions do not exist in S3: changes are accepted and not stored, so that copies do not fail.
func (d *disk) Chmod(string, os.FileMode) error { return nil }
func (d *disk) Lchown(string, int, int) error   { return nil }
func (d *disk) Chown(string, int, int) error    { return nil }
func (d *disk) Chtimes(n string, a, m time.Time) error {
	err := d.v.Chtimes(n, a, m)
	if errors.Is(err, vfs.ENOSYS) {
		return nil
	}
	return err
}

// ---------- NFS server ----------

const folder = "/bucket"

type handler struct {
	*disk
	a *store
}

func (s *handler) Mount(_ context.Context, c net.Conn, r nfs.MountRequest) (nfs.MountStatus, billy.Filesystem, []nfs.AuthFlavor) {
	au := []nfs.AuthFlavor{nfs.AuthFlavorUnix, nfs.AuthFlavorNull}
	if path.Clean("/"+string(r.Dirpath)) != folder {
		return nfs.MountStatusErrNoEnt, s.disk, au
	}
	log.Printf("mounted by %s", c.RemoteAddr())
	return nfs.MountStatusOk, s.disk, au
}
func (s *handler) Exports() []string { return []string{folder} }
func (s *handler) Change(billy.Filesystem) billy.Change {
	return s.disk
}
func (s *handler) FSStat(_ context.Context, _ billy.Filesystem, r *nfs.FSStat) error {
	// The space hosts see is what is left to copy in one go: what is already in the bucket does not take it up
	total, free := s.a.space()
	r.TotalSize, r.FreeSize, r.AvailableSize = total, free, free
	return nil
}
func (s *handler) ToHandle(_ billy.Filesystem, p []string) []byte {
	return binary.BigEndian.AppendUint64(bytes.Clone(s.ix.vol), s.ix.of(path.Join(p...)))
}
func (s *handler) FromHandle(b []byte) (billy.Filesystem, []string, error) {
	if len(b) != 16 || !bytes.Equal(b[:8], s.ix.vol) {
		return nil, nil, &nfs.NFSStatusError{NFSStatus: nfs.NFSStatusStale}
	}
	p, ok := s.ix.find(binary.BigEndian.Uint64(b[8:]))
	if !ok {
		return nil, nil, &nfs.NFSStatusError{NFSStatus: nfs.NFSStatusStale}
	}
	if p == "" {
		return s.disk, []string{}, nil
	}
	return s.disk, strings.Split(p, "/"), nil
}
func (s *handler) InvalidateHandle(billy.Filesystem, []byte) error { return nil } // Rename and Remove already do it
func (s *handler) HandleLimit() int                                { return 1 << 30 }

// ---------- only the authorized hosts ----------

type allowed struct {
	mu   sync.RWMutex
	ips  map[string]bool
	seen map[string]time.Time
}

func (p *allowed) put(l []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ips = map[string]bool{}
	for _, i := range l {
		p.ips[i] = true
	}
}
func (p *allowed) valid(a net.Addr) bool {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ips[h] {
		return false
	}
	p.seen[h] = time.Now()
	return true
}

type filtered struct {
	net.Listener
	p *allowed
}

type watched struct {
	net.Conn
	p *allowed
}

// Read checks again on every request: when a host is withdrawn, its open connection stops being valid.
func (v watched) Read(b []byte) (int, error) {
	n, err := v.Conn.Read(b)
	if err == nil && !v.p.valid(v.RemoteAddr()) {
		v.Conn.Close()
		return 0, net.ErrClosed
	}
	return n, err
}

func (l filtered) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.p.valid(c.RemoteAddr()) {
			return watched{c, l.p}, nil
		}
		c.Close()
	}
}

// ---------- portmapper (RFC 1833, version 2) ----------

// ESXi asks here which port NFS and MOUNT are on. It only answers that.
func portmapReply(m []byte) []byte {
	u := func(i int) uint32 { return binary.BigEndian.Uint32(m[i:]) }
	if len(m) < 40 || u(4) != 0 || u(8) != 2 {
		return nil
	}
	p := 24
	for range 2 { // credentials and verifier
		if len(m) < p+8 {
			return nil
		}
		n := int(u(p + 4))
		if n > 400 {
			return nil
		}
		p += 8 + (n+3)/4*4
	}
	r := append(bytes.Clone(m[:4]), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	w := func(v ...uint32) {
		for _, x := range v {
			r = binary.BigEndian.AppendUint32(r, x)
		}
	}
	services := [][3]uint32{{100000, 2, 111}, {100003, 3, nfsPort}, {100005, 3, nfsPort}}
	switch prog, view, proc := u(12), u(16), u(20); {
	case prog != 100000:
		w(1)
	case view != 2:
		w(2, 2, 2)
	case proc == 0:
		w(0)
	case proc == 3 && len(m) >= p+16:
		port := uint32(0)
		for _, s := range services {
			if u(p) == s[0] && u(p+4) == s[1] && u(p+8) == 6 {
				port = s[2]
			}
		}
		// showmount and some clients ask with the wrong version: the later conversation tells them which one there is
		if port == 0 && u(p+8) == 6 && (u(p) == 100003 || u(p) == 100005) {
			port = nfsPort
		}
		w(0, port)
	case proc == 4:
		w(0)
		for _, s := range services {
			w(1, s[0], s[1], 6, s[2])
		}
		w(0)
	default:
		w(3)
	}
	return r
}

func portmap(ip string, p *allowed) error {
	t, err := net.Listen("tcp", ip+":111")
	if err != nil {
		return err
	}
	u, err := net.ListenPacket("udp", ip+":111")
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			if p.valid(a) {
				if r := portmapReply(b[:n]); r != nil {
					u.WriteTo(r, a)
				}
			}
		}
	}()
	go func() {
		for {
			c, err := filtered{t, p}.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					c.SetDeadline(time.Now().Add(time.Minute))
					var h [4]byte
					if _, err := readFull(c, h[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(h[:]) &^ (1 << 31)
					if n > 2048 {
						return
					}
					b := make([]byte, n)
					if _, err := readFull(c, b); err != nil {
						return
					}
					r := portmapReply(b)
					if r == nil {
						return
					}
					c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(r))|1<<31), r...))
				}
			}()
		}
	}()
	return nil
}
