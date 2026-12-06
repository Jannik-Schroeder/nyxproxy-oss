package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jannik-schroeder/nyxproxy-oss/pkg/metrics"
)

// Run the actual CLI with its signal handling and exit codes in a child process.
func TestProxyProcess(t *testing.T) {
	if os.Getenv("NYXPROXY_TEST_PROCESS") == "1" {
		main()
		os.Exit(0)
	}
}

func localListener(t *testing.T, address string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func process(t *testing.T, mode, proxyAddr, monitorAddr string) *exec.Cmd {
	t.Helper()
	dir := t.TempDir()
	_, proxyPort, _ := net.SplitHostPort(proxyAddr)
	_, monitorPort, _ := net.SplitHostPort(monitorAddr)
	settings := fmt.Sprintf(`proxy:
  type: %s
  listen_address: 127.0.0.1
  listen_port: %s
  username: test
  password: test
network:
  interface_name: lo
  ipv4_enabled: true
  ipv6_enabled: true
monitoring:
  enabled: true
  port: %s
`, mode, proxyPort, monitorPort)
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestProxyProcess$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "NYXPROXY_TEST_PROCESS=1", "GORACE=atexit_sleep_ms=0")
	return cmd
}

func TestOccupiedPort(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux loopback interface")
	}
	proxy := localListener(t, "127.0.0.1:0")
	defer proxy.Close()
	monitor := localListener(t, "127.0.0.1:0")
	addr := monitor.Addr().String()
	monitor.Close()
	for _, mode := range []string{"socks5", "https"} {
		cmd := process(t, mode, proxy.Addr().String(), addr)
		output, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !bytes.Contains(output, []byte("address already in use")) {
			t.Fatalf("%s: %v: %s", mode, err, output)
		}
	}
}

func TestProxyTraffic(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux loopback interface")
	}
	for _, mode := range []string{"https", "socks5"} {
		t.Run(mode, func(t *testing.T) { testTraffic(t, mode) })
	}
}

// Select a port free on both loopback families so an unrelated IPv4
// service cannot satisfy the first connection attempt in the fallback test.
func fallbackListener(t *testing.T) net.Listener {
	t.Helper()
	for attempt := 0; attempt < 10; attempt++ {
		v4 := localListener(t, "127.0.0.1:0")
		_, port, _ := net.SplitHostPort(v4.Addr().String())
		v6, err := net.Listen("tcp6", net.JoinHostPort("::1", port))
		v4.Close()
		if err == nil {
			return v6
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Fatal("could not reserve a port for the dual-stack test")
	return nil
}

func testTraffic(t *testing.T, mode string) {
	proxy := localListener(t, "127.0.0.1:0")
	monitor := localListener(t, "127.0.0.1:0")
	proxyAddr, monitorAddr := proxy.Addr().String(), monitor.Addr().String()
	proxy.Close()
	monitor.Close()
	cmd := process(t, mode, proxyAddr, monitorAddr)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Errorf("shutdown: %v: %s", err, logs.String())
		}
	})

	statsClient := http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	defer statsClient.CloseIdleConnections()
	waitStats := func(check func(metrics.Stats) bool) {
		t.Helper()
		var stats metrics.Stats
		for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
			resp, err := statsClient.Get("http://" + monitorAddr + "/stats")
			if err != nil {
				continue
			}
			err = json.NewDecoder(resp.Body).Decode(&stats)
			resp.Body.Close()
			if err == nil && check(stats) {
				return
			}
		}
		t.Fatalf("unexpected stats: %+v", stats)
	}
	waitStats(func(s metrics.Stats) bool { return s.TotalConnections == 0 })
	// Ensure the proxy listener is ready. This accepted socket also checks disconnect accounting.
	for until := time.Now().Add(5 * time.Second); ; {
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(until) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitStats(func(s metrics.Stats) bool { return s.TotalConnections == 1 && s.ActiveConnections == 0 })

	var followed atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		followed.Add(1)
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()
	tlsOrigin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "v6") }))
	tlsOrigin.Listener.Close()
	v6 := fallbackListener(t)
	tlsOrigin.Listener = v6
	tlsOrigin.StartTLS()
	defer tlsOrigin.Close()
	scheme := "http"
	if mode == "socks5" {
		scheme = "socks5"
	}
	proxyURL := &url.URL{Scheme: scheme, Host: proxyAddr, User: url.UserPassword("test", "test")}
	tr := tlsOrigin.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer tr.CloseIdleConnections()
	get := func(address string, status int) string {
		t.Helper()
		resp, err := client.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("%s: %s %s %v", address, resp.Status, body, err)
		}
		if status == 302 && resp.Header.Get("Location") != "/final" {
			t.Fatalf("Location: %q", resp.Header.Get("Location"))
		}
		return string(body)
	}
	get(origin.URL+"/redirect", 302)
	if followed.Load() != 0 {
		t.Fatal("proxy followed redirect")
	}
	if get(origin.URL+"/final", 200) != "origin" {
		t.Fatal("wrong origin body")
	}
	expectedRequests := int64(2)
	if mode == "socks5" {
		// Two HTTP requests share one SOCKS tunnel.
		expectedRequests = 1
	}
	waitStats(func(s metrics.Stats) bool {
		return s.TotalConnections == 2 && s.ActiveConnections == 1 && s.TotalRequests == expectedRequests && s.BytesSent > 0 && s.BytesReceived > 0
	})
	// localhost resolves to both families. Only the IPv6 origin accepts this port.
	// Keep the certificate's loopback IP as the TLS server name.
	tr.CloseIdleConnections()
	ipv6Transport := tr.Clone()
	ipv6Transport.TLSClientConfig.ServerName = "::1"
	client.Transport = ipv6Transport
	defer ipv6Transport.CloseIdleConnections()
	addr := "https://localhost:" + strconv.Itoa(v6.Addr().(*net.TCPAddr).Port)
	if get(addr, 200) != "v6" {
		t.Fatal("wrong IPv6 origin body")
	}
	ipv6Transport.CloseIdleConnections()
	waitStats(func(s metrics.Stats) bool {
		return s.TotalConnections == 3 && s.TotalRequests == expectedRequests+1 && s.ActiveConnections == 0
	})
}
