package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Settings is what is saved on the VM's disk.
type Settings struct {
	Token  string   `json:"token"` // digest of the token the panel gets in with
	Hosts  []string `json:"hosts"`
	Bucket *Bucket  `json:"bucket"`
}

type api struct {
	mu          sync.Mutex
	cfg         Settings
	sto         *store
	cert        tls.Certificate
	fingerprint string
	seed        string
}

func write(f string, b []byte) error { // either it ends up whole or it does not change
	t := f + ".new"
	h, err := os.OpenFile(t, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(b)
	if err == nil {
		err = h.Sync()
	}
	if e := h.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(t, f); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(f))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// identity creates this VM's certificate the first time. The key never leaves its disk.
func (a *api) identity() error {
	fc, fk := filepath.Join(data, "cert.pem"), filepath.Join(data, "key.pem")
	c, err := tls.LoadX509KeyPair(fc, fk)
	if err != nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		m := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "S3 gateway"}, NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter: time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC), IPAddresses: []net.IP{net.ParseIP(ip)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		d, err := x509.CreateCertificate(rand.Reader, m, m, k.Public(), k)
		if err != nil {
			return err
		}
		kd, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		if err := write(fk, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})); err != nil {
			return err
		}
		if err := write(fc, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})); err != nil {
			return err
		}
		if c, err = tls.LoadX509KeyPair(fc, fk); err != nil {
			return err
		}
	}
	h := sha256.Sum256(c.Certificate[0])
	a.cert, a.fingerprint = c, hex.EncodeToString(h[:])
	return nil
}

func signature(password, text string) string {
	h := hmac.New(sha256.New, []byte(password))
	h.Write([]byte(text))
	return hex.EncodeToString(h.Sum(nil))
}

func digest(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func (a *api) save(n Settings) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := write(filepath.Join(data, "settings.json"), b); err != nil {
		return err
	}
	a.cfg = n
	return nil
}

func reply(w http.ResponseWriter, c int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(c)
	json.NewEncoder(w).Encode(v)
}
func deny(w http.ResponseWriter, c int, t string) { reply(w, c, map[string]string{"error": t}) }

func (a *api) state() map[string]any {
	a.sto.mu.Lock()
	defer a.sto.mu.Unlock()
	n, by := a.sto.pending()
	t, l := statfs()
	r := map[string]any{"version": version, "name": conf.Name, "at": time.Now().Unix(), "powered_on": int(time.Since(started).Seconds()), "total": t, "free_space": l,
		"pending_count": n, "pending_bytes": by, "configured": a.sto.want != nil, "published": a.sto.srv != nil, "failure": a.sto.failure}
	if a.sto.srv == nil { // whatever is on the disk will be known when the S3 is reached
		r["pending_count"], r["pending_bytes"] = nil, nil
	}
	if !a.sto.since.IsZero() {
		r["failing_since"] = a.sto.since.Unix()
	}
	if b := a.sto.want; b != nil {
		r["bucket"], r["prefix"], r["address"], r["read_only"], r["key_id"] = b.Bucket, b.Prefix, b.Address, b.ReadOnly, b.KeyID
	}
	q, retry := []map[string]any{}, 0
	for _, x := range queue() {
		if x.Tries > 1 {
			retry++
		}
		if len(q) < 20 {
			q = append(q, map[string]any{"name": x.Name, "bytes": x.Size, "uploading": x.Uploading, "attempts": x.Tries})
		}
	}
	r["queue"], r["retries"] = q, retry
	seen := map[string]int64{}
	a.sto.hosts.mu.RLock()
	for h, t := range a.sto.hosts.seen {
		seen[h] = t.Unix()
	}
	a.sto.hosts.mu.RUnlock()
	r["hosts"], r["seen_ones"] = a.cfg.Hosts, seen
	return r
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<18)
	if r.URL.Path == "/hello" { // proves that this VM is the one the panel created, without telling the secret
		challenge := r.URL.Query().Get("challenge")
		if len(challenge) < 16 || len(challenge) > 100 {
			deny(w, 400, "challenge")
			return
		}
		a.mu.Lock()
		free := a.cfg.Token == ""
		a.mu.Unlock()
		s := ""
		if free {
			s = signature(a.seed, "hello|"+challenge+"|"+a.fingerprint)
		}
		reply(w, 200, map[string]any{"signature": s, "version": version, "free_space": free})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	good := a.cfg.Token != "" && subtle.ConstantTimeCompare([]byte(digest(f)), []byte(a.cfg.Token)) == 1
	if a.cfg.Token == "" && r.URL.Path == "/claim" {
		good = subtle.ConstantTimeCompare([]byte(f), []byte(signature(a.seed, "claim"))) == 1
	}
	if !good {
		time.Sleep(300 * time.Millisecond)
		deny(w, 401, "Not authorized.")
		return
	}
	reads := func(v any) bool {
		if r.Method != "POST" {
			deny(w, 405, "POST")
			return false
		}
		if err := json.NewDecoder(r.Body).Decode(v); err != nil {
			deny(w, 400, "The request is not understood.")
			return false
		}
		return true
	}
	n := a.cfg
	switch r.URL.Path {
	case "/claim": // the panel swaps the single-use secret for its token
		var d struct{ Token string }
		if !reads(&d) {
			return
		}
		if len(d.Token) < 32 {
			deny(w, 400, "token")
			return
		}
		n.Token = digest(d.Token)
		if err := a.save(n); err != nil {
			deny(w, 500, err.Error())
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
	case "/state":
		reply(w, 200, a.state())
	case "/test":
		var b Bucket
		if !reads(&b) {
			return
		}
		a.inherit(&b)
		setClock(&b)
		previous := ""
		if a.cfg.Bucket != nil {
			previous = a.cfg.Bucket.CA
		}
		if err := authorities(b.CA); err != nil {
			deny(w, 400, err.Error())
			return
		}
		av, err := b.test(context.Background())
		authorities(previous)
		if err != nil {
			deny(w, 422, step(err)+reason(err))
			return
		}
		reply(w, 200, map[string]any{"ok": true, "warnings": av})
	case "/configure":
		var d struct {
			Hosts  []string
			Bucket *Bucket
		}
		if !reads(&d) {
			return
		}
		if d.Hosts != nil {
			for _, h := range d.Hosts {
				if net.ParseIP(h).To4() == nil {
					deny(w, 400, "Invalid host IP.")
					return
				}
			}
			n.Hosts = d.Hosts
		}
		if d.Bucket != nil {
			a.inherit(d.Bucket)
			if v := n.Bucket; v != nil && (v.root() != d.Bucket.root() || v.Address != d.Bucket.Address) {
				if p, _ := a.sto.pending(); p > 0 {
					deny(w, 409, fmt.Sprintf("%d files are still waiting to upload to the current bucket. Wait for them to finish.", p))
					return
				}
			}
			n.Bucket = d.Bucket
		}
		if err := a.save(n); err != nil {
			deny(w, 500, err.Error())
			return
		}
		a.sto.hosts.put(n.Hosts)
		if d.Bucket != nil {
			a.sto.request(n.Bucket)
			if err := a.sto.start(n.Bucket); err != nil {
				a.sto.mu.Lock()
				a.sto.noteFailure(err)
				a.sto.mu.Unlock()
				go a.sto.keep(n.Bucket)
				deny(w, 422, reason(err))
				return
			}
		}
		reply(w, 200, a.state())
	case "/power_off", "/restart":
		if r.Method != "POST" {
			deny(w, 405, "POST")
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); shutdown(r.URL.Path == "/restart") }()
	default:
		deny(w, 404, "Does not exist.")
	}
}

// inherit: the panel does not store the secret key, so when something else changes it may send it empty.
func (a *api) inherit(b *Bucket) {
	if v := a.cfg.Bucket; b.Secret == "" && v != nil && v.KeyID == b.KeyID && v.Address == b.Address {
		b.Secret = v.Secret
	}
}

func step(err error) string {
	for p, t := range map[string]string{"listing: ": "Listing the content: ", "writing: ": "Writing a test file: ", "reading: ": "Reading the test file: ", "deleting: ": "Deleting the test file: "} {
		if strings.HasPrefix(err.Error(), p) {
			return t
		}
	}
	return ""
}

func (a *api) serve() error {
	if b, err := os.ReadFile(filepath.Join(data, "settings.json")); err == nil {
		if err := json.Unmarshal(b, &a.cfg); err != nil {
			return fmt.Errorf("settings.json: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := a.identity(); err != nil {
		return err
	}
	a.sto.hosts.put(a.cfg.Hosts)
	l, err := tls.Listen("tcp", ip+":8443", &tls.Config{Certificates: []tls.Certificate{a.cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return err
	}
	s := &http.Server{Handler: a, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { die(fmt.Sprint("API: ", s.Serve(l))) }()
	if a.cfg.Bucket != nil {
		a.sto.request(a.cfg.Bucket)
		go a.sto.keep(a.cfg.Bucket)
	}
	go a.sto.watch()
	go func() {
		for range time.Tick(6 * time.Hour) {
			if a.cfg.Bucket != nil {
				setClock(a.cfg.Bucket)
			}
		}
	}()
	return nil
}
