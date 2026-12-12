// Command wg-go-harness runs the real wireguard-go device implementation with
// a userspace TUN backed by stdin/stdout, so Rust integration tests can drive
// it without root, a TUN device, or a network namespace.
//
// Inner IP packets are framed as a big-endian u32 length followed by the
// packet bytes. The harness writes "READY <udp-port>\n" to stdout once the
// device is configured and listening, then switches to binary framing.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const mtu = 1420

// pipeTun implements tun.Device on top of two byte streams. Read consumes
// outbound inner packets from the test; Write emits decrypted inner packets
// back to the test.
type pipeTun struct {
	in        io.Reader
	out       io.Writer
	events    chan tun.Event
	done      chan struct{}
	readErr   error
	doneOnce  sync.Once
	closeOnce sync.Once
	writeMu   sync.Mutex
}

func newPipeTun(in io.Reader, out io.Writer) *pipeTun {
	return &pipeTun{
		in:     in,
		out:    out,
		events: make(chan tun.Event, 1),
		done:   make(chan struct{}),
	}
}

func (t *pipeTun) File() *os.File { return os.Stdin }

func (t *pipeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(t.in, hdr[:]); err != nil {
		t.fail(err)
		return 0, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n > len(bufs[0])-offset {
		err := fmt.Errorf("inner packet length %d exceeds buffer space %d", n, len(bufs[0])-offset)
		t.fail(err)
		return 0, err
	}
	if _, err := io.ReadFull(t.in, bufs[0][offset:offset+n]); err != nil {
		t.fail(err)
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (t *pipeTun) Write(bufs [][]byte, offset int) (int, error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	for _, buf := range bufs {
		pkt := buf[offset:]
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(pkt)))
		if _, err := t.out.Write(hdr[:]); err != nil {
			return 0, err
		}
		if _, err := t.out.Write(pkt); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (t *pipeTun) MTU() (int, error)        { return mtu, nil }
func (t *pipeTun) Name() (string, error)    { return "wgtest0", nil }
func (t *pipeTun) Events() <-chan tun.Event { return t.events }
func (t *pipeTun) BatchSize() int           { return 1 }

func (t *pipeTun) Close() error {
	t.closeOnce.Do(func() {
		close(t.events)
		// Unblock a Read that is waiting on stdin.
		_ = os.Stdin.Close()
	})
	return nil
}

func (t *pipeTun) fail(err error) {
	t.doneOnce.Do(func() {
		t.readErr = err
		close(t.done)
	})
}

func main() {
	var (
		privateKey   = flag.String("private-key", "", "device private key (hex)")
		peerPublic   = flag.String("peer-public-key", "", "peer public key (hex)")
		presharedKey = flag.String("preshared-key", "", "optional preshared key (hex)")
		peerEndpoint = flag.String("peer-endpoint", "", "peer UDP endpoint (ip:port)")
		listenPort   = flag.Uint("listen-port", 0, "UDP listen port (0 = ephemeral)")
		allowedIPs   = flag.String("allowed-ips", "0.0.0.0/0,::/0", "comma-separated allowed IPs")
		keepalive    = flag.Uint("persistent-keepalive", 0, "persistent keepalive interval in seconds")
		verbose      = flag.Bool("verbose", false, "log wireguard-go internals to stderr")
	)
	flag.Parse()

	if *privateKey == "" || *peerPublic == "" {
		fatalf("--private-key and --peer-public-key are required")
	}

	var conf strings.Builder
	fmt.Fprintf(&conf, "private_key=%s\n", *privateKey)
	fmt.Fprintf(&conf, "listen_port=%d\n", *listenPort)
	fmt.Fprintf(&conf, "public_key=%s\n", *peerPublic)
	if *presharedKey != "" {
		fmt.Fprintf(&conf, "preshared_key=%s\n", *presharedKey)
	}
	if *peerEndpoint != "" {
		fmt.Fprintf(&conf, "endpoint=%s\n", *peerEndpoint)
	}
	if *keepalive > 0 {
		fmt.Fprintf(&conf, "persistent_keepalive_interval=%d\n", *keepalive)
	}
	for _, ip := range strings.Split(*allowedIPs, ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			fmt.Fprintf(&conf, "allowed_ip=%s\n", ip)
		}
	}
	conf.WriteString("\n")

	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	if *verbose {
		logger.Verbosef = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "DEBUG: "+format+"\n", args...)
		}
		logger.Errorf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
		}
	}

	t := newPipeTun(os.Stdin, os.Stdout)
	dev := device.NewDevice(t, conn.NewDefaultBind(), logger)
	defer dev.Close()

	if err := dev.IpcSet(conf.String()); err != nil {
		fatalf("IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		fatalf("Up: %v", err)
	}

	// Report the actual port chosen by the bind (listen_port may be 0).
	state, err := dev.IpcGet()
	if err != nil {
		fatalf("IpcGet: %v", err)
	}
	port := ""
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = v
			break
		}
	}
	if port == "" {
		fatalf("device did not report a listen port")
	}
	fmt.Printf("READY %s\n", port)

	<-t.done
	if t.readErr != nil && t.readErr != io.EOF && !strings.Contains(t.readErr.Error(), "file already closed") {
		fatalf("TUN read failed: %v", t.readErr)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "wg-go-harness: "+format+"\n", args...)
	os.Exit(1)
}
