// S3 gateway: the only program of a minimal VM. It publishes a bucket over NFS to the hosts the panel says.
//
// It starts as process 1, on the Linux kernel and nothing else: no shell, no SSH and no package manager.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	_ "golang.org/x/crypto/x509roots/fallback"
	"golang.org/x/sys/unix"
)

const nfsPort = 2049

var (
	version = "1.0.0"
	data    = "/data"
	ip      string
	conf    Config
	started = time.Now()
	sto     = &store{hosts: &allowed{ips: map[string]bool{}, seen: map[string]time.Time{}}}
	once    sync.Once
)

// Config goes on the boot CD: only the network and a single-use secret.
type Config struct {
	Name    string   `json:"name"`
	IP      string   `json:"ip"` // with prefix: 10.0.0.5/24
	Gateway string   `json:"gateway_ip"`
	DNS     []string `json:"dns"`
	Seed    string   `json:"seed"`
}

func readFull(r io.Reader, b []byte) (int, error) { return io.ReadFull(r, b) }

func main() {
	log.SetFlags(log.Ltime)
	debug.SetGCPercent(50)
	if os.Getpid() != 1 { // tests outside the VM
		outsideVM()
		return
	}
	defer func() {
		if e := recover(); e != nil {
			die(fmt.Sprint(e))
		}
	}()
	os.Setenv("PATH", "/")
	os.Setenv("HOME", "/tmp")
	for _, m := range [][3]string{{"proc", "/proc", "proc"}, {"sysfs", "/sys", "sysfs"}, {"devtmpfs", "/dev", "devtmpfs"}, {"tmpfs", "/tmp", "tmpfs"}} {
		os.MkdirAll(m[1], 0o755)
		if err := syscall.Mount(m[0], m[1], m[2], syscall.MS_NOSUID, ""); err != nil && !errors.Is(err, syscall.EBUSY) {
			log.Printf("mount %s: %v", m[1], err)
		}
	}
	var yes syscall.Sysinfo_t
	syscall.Sysinfo(&yes)
	debug.SetMemoryLimit(int64(yes.Totalram) * 6 / 10)
	log.Printf("S3 gateway %s", version)
	if err := readConf(); err != nil {
		die(err.Error())
	}
	syscall.Sethostname([]byte("s3-gateway"))
	if err := network(); err != nil {
		die("network: " + err.Error())
	}
	if err := prepareDisk(); err != nil {
		die("disk: " + err.Error())
	}
	go button()
	if err := serveAll(); err != nil {
		die(err.Error())
	}
	for {
		screen()
		time.Sleep(30 * time.Second)
	}
}

func serveAll() error {
	if err := portmap(ip, sto.hosts); err != nil {
		return err
	}
	return (&api{sto: sto, seed: conf.Seed}).serve()
}

func screen() {
	sto.mu.Lock()
	defer sto.mu.Unlock()
	t := "not configured: finish it in the panel"
	if sto.b != nil {
		t = "publishes " + sto.b.root()
	}
	if sto.failure != "" {
		t += ". WARNING: " + strings.TrimSuffix(sto.failure, ".")
	}
	n, _ := sto.pending()
	log.Printf("%s, %s, %s. Waiting to upload: %d", conf.Name, conf.IP, t, n)
}

func die(t string) {
	log.Printf("ERROR: %s", t)
	if os.Getpid() != 1 {
		os.Exit(1)
	}
	time.Sleep(20 * time.Second) // time to read it on the VM's screen
	shutdown(true)
}

func shutdown(restart bool) {
	once.Do(func() {
		log.Print("closing…")
		finish := make(chan bool)
		go func() { sto.mu.Lock(); sto.stop(); close(finish) }()
		select {
		case <-finish:
		case <-time.After(20 * time.Second):
		}
		if os.Getpid() != 1 {
			os.Exit(0)
		}
		if sto.ix != nil {
			sto.ix.db.Close()
		}
		syscall.Sync()
		syscall.Unmount(data, syscall.MNT_DETACH)
		syscall.Sync()
		o := syscall.LINUX_REBOOT_CMD_POWER_OFF
		if restart {
			o = syscall.LINUX_REBOOT_CMD_RESTART
		}
		syscall.Reboot(o)
	})
	select {}
}

func blocks() (l []string) {
	d, _ := os.ReadDir("/sys/block")
	for _, x := range d {
		l = append(l, x.Name())
	}
	return
}

func readConf() error {
	os.MkdirAll("/cd", 0o755)
	for range 40 { // drives take a while to appear
		for _, b := range blocks() {
			if !strings.HasPrefix(b, "sr") {
				continue
			}
			if syscall.Mount("/dev/"+b, "/cd", "iso9660", syscall.MS_RDONLY, "") != nil {
				continue
			}
			t, err := os.ReadFile("/cd/config.jsn")
			syscall.Unmount("/cd", 0)
			if err != nil {
				continue
			}
			t = bytes.TrimRight(t, " \x00\n")
			if err := json.Unmarshal(t, &conf); err != nil {
				return fmt.Errorf("the CD configuration is not understood: %w", err)
			}
			if len(conf.Seed) < 32 {
				return errors.New("this CD was not prepared by the panel")
			}
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("the gateway CD was not found")
}

func network() error {
	addr, err := netlink.ParseAddr(conf.IP)
	if err != nil {
		return err
	}
	ip = addr.IP.String()
	if it, err := netlink.LinkByName("lo"); err == nil {
		netlink.LinkSetUp(it)
	}
	var l netlink.Link
	for range 40 {
		ls, _ := netlink.LinkList()
		for _, x := range ls {
			if x.Attrs().Flags&net.FlagLoopback == 0 && len(x.Attrs().HardwareAddr) == 6 {
				l = x
				break
			}
		}
		if l != nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if l == nil {
		return errors.New("the VM has no network adapter")
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	if err := netlink.AddrAdd(l, addr); err != nil {
		return err
	}
	os.WriteFile("/proc/sys/net/ipv4/conf/all/arp_notify", []byte("1"), 0)
	if conf.Gateway != "" {
		g := net.ParseIP(conf.Gateway)
		if g == nil {
			return errors.New("invalid network gateway")
		}
		var e error
		for range 20 {
			if e = netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: g}); e == nil || errors.Is(e, syscall.EEXIST) {
				e = nil
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if e != nil {
			return e
		}
	}
	var r strings.Builder
	for _, d := range conf.DNS {
		if net.ParseIP(d) != nil {
			fmt.Fprintf(&r, "nameserver %s\n", d)
		}
	}
	os.MkdirAll("/etc", 0o755)
	return os.WriteFile("/etc/resolv.conf", []byte(r.String()), 0o644)
}

// prepareDisk mounts the data disk. It only formats an empty one: never one with something in it.
func prepareDisk() error {
	var d string
	for range 40 {
		for _, b := range blocks() {
			if strings.HasPrefix(b, "sd") || strings.HasPrefix(b, "vd") || strings.HasPrefix(b, "nvme") {
				d = "/dev/" + b
				break
			}
		}
		if d != "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if d == "" {
		return errors.New("the VM has no data disk")
	}
	f, err := os.Open(d)
	if err != nil {
		return err
	}
	c := make([]byte, 1<<20)
	_, err = io.ReadFull(f, c)
	size, _ := f.Seek(0, io.SeekEnd)
	f.Close()
	if err != nil {
		return err
	}
	switch {
	case binary.LittleEndian.Uint16(c[0x438:]) == 0xEF53 && string(bytes.TrimRight(c[0x478:0x488], "\x00")) == "GATEWAY":
		// 0 clean, 1 corrected. Anything beyond that needs a person.
		if o, err := exec.Command("/e2fsck", "-p", d).CombinedOutput(); err != nil {
			var x *exec.ExitError
			if !errors.As(err, &x) || x.ExitCode() > 1 {
				return fmt.Errorf("the data disk has errors: %s", o)
			}
		}
	case len(bytes.Trim(c, "\x00")) == 0:
		log.Print("new disk: formatting")
		if o, err := exec.Command("/mke2fs", "-q", "-t", "ext4", "-L", "GATEWAY", "-m", "0", "-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard", d).CombinedOutput(); err != nil {
			return fmt.Errorf("formatting: %v %s", err, o)
		}
	default:
		return errors.New("the disk has data that is not the gateway's, and I will not touch it")
	}
	os.MkdirAll(data, 0o700)
	if err := syscall.Mount(d, data, "ext4", syscall.MS_NOATIME|syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID, "errors=panic,nodelalloc"); err != nil {
		return err
	}
	// if the VM's disk was expanded, it is used
	var s syscall.Statfs_t
	if syscall.Statfs(data, &s) == nil && uint64(size) > (s.Blocks*uint64(s.Bsize))/100*108 {
		if h, err := os.Open(data); err == nil {
			n := uint64(size) / uint64(s.Bsize)
			if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, h.Fd(), 0x40086610, uintptr(unsafe.Pointer(&n))); e != 0 && e != syscall.EINVAL {
				log.Printf("expanding: %v", e)
			}
			h.Close()
		}
	}
	return nil
}

// button handles the orderly shutdown the hypervisor asks for (ACPI button).
func button() {
	l, _ := filepath.Glob("/dev/input/event*")
	for _, f := range l {
		go func() {
			h, err := os.Open(f)
			if err != nil {
				return
			}
			b := make([]byte, 24)
			for {
				if _, err := io.ReadFull(h, b); err != nil {
					return
				}
				if binary.LittleEndian.Uint16(b[16:]) == unix.EV_KEY && binary.LittleEndian.Uint16(b[18:]) == 116 && b[20] == 1 {
					shutdown(false)
				}
			}
		}()
	}
}

// tests: gateway DIRECTORY CONFIG.json, without a VM.
func outsideVM() {
	if len(os.Args) < 3 {
		fmt.Println("gateway", version)
		return
	}
	data = os.Args[1]
	b, err := os.ReadFile(os.Args[2])
	if err == nil {
		err = json.Unmarshal(b, &conf)
	}
	if err != nil {
		log.Fatal(err)
	}
	ip, _, _ = strings.Cut(conf.IP, "/")
	if err := serveAll(); err != nil {
		log.Fatal(err)
	}
	select {}
}
