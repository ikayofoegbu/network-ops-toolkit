// Disposable loopback peer for the M5 interoperability and measurement lab.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const loopback = "127.0.0.1"

type observation struct {
	Profile   string `json:"profile,omitempty"`
	Warmup    bool   `json:"warmup,omitempty"`
	OK        bool   `json:"ok"`
	Group     string `json:"group,omitempty"`
	Cipher    string `json:"cipher,omitempty"`
	Resumed   bool   `json:"resumed"`
	Retry     bool   `json:"hello_retry_request"`
	ElapsedNS int64  `json:"elapsed_ns,omitempty"`
	Sent      int    `json:"sent_tls_bytes,omitempty"`
	Received  int    `json:"received_tls_bytes,omitempty"`
	Error     string `json:"error,omitempty"`
}

type countedConn struct {
	net.Conn
	sent, received int
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received += n
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.sent += n
	return n, err
}

func config(profile string) (*tls.Config, error) {
	groups := map[string][]tls.CurveID{
		"classical": {tls.X25519},
		"dual":      {tls.X25519MLKEM768, tls.X25519},
		"hybrid":    {tls.X25519MLKEM768},
	}
	selected, ok := groups[profile]
	if !ok {
		return nil, fmt.Errorf("unknown group profile %q", profile)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       selected,
		SessionTicketsDisabled: true,
	}, nil
}

func result(conn *tls.Conn, err error) observation {
	if err != nil {
		return observation{Error: err.Error()}
	}
	s := conn.ConnectionState()
	return observation{OK: true, Group: s.CurveID.String(), Cipher: tls.CipherSuiteName(s.CipherSuite),
		Resumed: s.DidResume, Retry: s.HelloRetryRequest}
}

func serve(profile, cert, key string) error {
	cfg, err := config(profile)
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	cfg.Certificates = []tls.Certificate{pair}
	listener, err := net.Listen("tcp4", loopback+":0")
	if err != nil {
		return err
	}
	defer listener.Close()
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(map[string]string{"ready": listener.Addr().String()}); err != nil {
		return err
	}
	for {
		raw, err := listener.Accept()
		if err != nil {
			return err
		}
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		conn := tls.Server(raw, cfg)
		sample := result(conn, conn.Handshake())
		_ = conn.Close()
		if err := enc.Encode(sample); err != nil {
			return err
		}
	}
}

func dial(port, ca string, samples, warmups int) error {
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 || samples < 1 || samples > 500 || warmups < 0 || warmups > 50 {
		return fmt.Errorf("invalid loopback port or sample count")
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("invalid lab CA")
	}
	profiles := []string{"classical", "hybrid"}
	configs := make([]*tls.Config, len(profiles))
	for i, profile := range profiles {
		cfg, err := config(profile)
		if err != nil {
			return err
		}
		cfg.RootCAs, cfg.ServerName = roots, loopback
		configs[i] = cfg
	}
	enc := json.NewEncoder(os.Stdout)
	for iteration := range samples + warmups {
		for step := range profiles {
			i := (iteration + step) % len(profiles)
			raw, err := net.DialTimeout("tcp4", net.JoinHostPort(loopback, port), 3*time.Second)
			if err != nil {
				return err
			}
			_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
			wrapped := &countedConn{Conn: raw}
			conn := tls.Client(wrapped, configs[i])
			start := time.Now()
			err = conn.Handshake()
			elapsed := time.Since(start)
			sample := result(conn, err)
			sample.ElapsedNS = elapsed.Nanoseconds()
			sample.Sent, sample.Received = wrapped.sent, wrapped.received
			sample.Profile, sample.Warmup = profiles[i], iteration < warmups
			_ = raw.Close()
			if err := enc.Encode(sample); err != nil {
				return err
			}
		}
	}
	return nil
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Println(runtime.Version())
		return nil
	case len(args) == 4 && args[0] == "server":
		return serve(args[1], args[2], args[3])
	case len(args) == 5 && args[0] == "client":
		samples, sampleErr := strconv.Atoi(args[3])
		warmups, warmupErr := strconv.Atoi(args[4])
		if sampleErr != nil || warmupErr != nil {
			return fmt.Errorf("invalid sample or warmup count")
		}
		return dial(args[1], args[2], samples, warmups)
	default:
		return fmt.Errorf("expected version, server PROFILE CERT KEY, or client PORT CA SAMPLES WARMUPS")
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, strings.TrimSpace(err.Error()))
		os.Exit(1)
	}
}
