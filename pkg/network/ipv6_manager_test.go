package network

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Exercise the actual iproute2 and bind syscalls on a private loopback interface.
func TestPoolInNetworkNamespace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux network namespaces")
	}
	if os.Getenv("NYXPROXY_TEST_NETNS") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skipf("private network namespace unavailable: %v", err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestPoolInNetworkNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "NYXPROXY_TEST_NETNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("namespace test: %v\n%s", err, out)
		}
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" || ifaces[0].Flags&net.FlagUp != 0 {
		t.Fatal("expected a fresh network namespace")
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	m, err := NewIPv6Manager("lo", "2001:db8:152::/64", 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	first, err := m.GetRandomIPv6()
	if err != nil {
		t.Fatal(err)
	}
	bind := func(ip net.IP) error {
		l, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: ip})
		if err == nil {
			l.Close()
		}
		return err
	}
	if err := bind(first); err != nil {
		t.Fatal(err)
	}
	// Simulate a kernel add failure using the same iproute2 diagnostic as a capability failure.
	t.Run("replacement failure keeps current address", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ip"), []byte("#!/bin/sh\necho 'RTNETLINK answers: Operation not permitted' >&2\nexit 2\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		m.checkAndRotateIPs()
		current, err := m.GetRandomIPv6()
		if err != nil || !current.Equal(first) || m.GetTotalRotated() != 0 || bind(first) != nil {
			t.Fatalf("lost original address: %v %v", current, err)
		}
	})
	m.checkAndRotateIPs()
	next, err := m.GetRandomIPv6()
	if err != nil || first.Equal(next) || m.GetTotalRotated() != 1 || bind(next) != nil || bind(first) == nil {
		t.Fatalf("rotation: %v -> %v, %v", first, next, err)
	}
	m.Stop()
	if bind(next) == nil || m.GetPoolSize() != 0 {
		t.Fatal("address retained after shutdown")
	}
}

func TestPartialPoolCleanup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux loopback interface")
	}
	dir := t.TempDir()
	commands := filepath.Join(dir, "commands")
	t.Setenv("IP_COMMANDS", commands)
	t.Setenv("PATH", dir)
	// The first addition succeeds. The second fails, and only the owned address may be removed.
	script := `#!/bin/sh
if [ "$3" = add ] && [ -e "$IP_COMMANDS" ]; then
  echo 'RTNETLINK answers: File exists' >&2
  exit 2
fi
echo "$3 $4" >> "$IP_COMMANDS"
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewIPv6Manager("lo", "2001:db8:152::/64", 2, 1, 1); err == nil {
		t.Fatal("expected failed startup")
	}
	data, err := os.ReadFile(commands)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Fields(data)
	if len(lines) != 4 || string(lines[0]) != "add" || string(lines[2]) != "del" || !bytes.Equal(lines[1], lines[3]) || !strings.HasSuffix(string(lines[1]), "/128") {
		t.Fatalf("commands: %s", data)
	}
}
