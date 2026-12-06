package network

import (
	"fmt"
	"math/rand"
	"net"
	"os/exec"
	"sync"
	"time"
)

// IPStats tracks usage statistics for each IP in the pool
type IPStats struct {
	usageCount int       // How many times this IP was used
	lastUsed   time.Time // When was it last used
	addedAt    time.Time // When was it added to the pool
}

// IPv6Manager manages dynamic IPv6 address rotation with pre-populated IP pool
type IPv6Manager struct {
	mu            sync.Mutex
	interfaceName string
	subnet        *net.IPNet
	ipPool        []net.IP            // Pre-populated pool of IPs
	ipStats       map[string]*IPStats // Usage statistics per IP
	retired       map[string]bool     // Previously owned addresses awaiting removal
	poolIndex     int                 // Current position in the pool
	maxUsageCount int                 // Max times an IP can be used before rotation
	maxAge        time.Duration       // Max age of an IP before rotation
	stopOnce      sync.Once
	rotationStop  chan bool // Channel to stop the rotation goroutine
	totalRotated  int64     // Total number of IPs rotated
}

// NewIPv6Manager creates a new IPv6 manager with configurable rotation settings
func NewIPv6Manager(interfaceName string, subnet string, poolSize, maxUsage, maxAgeMinutes int) (*IPv6Manager, error) {
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet: %v", err)
	}

	ones, bits := ipnet.Mask.Size()
	if bits != 128 || ones > 126 || ipnet.IP.To4() != nil {
		return nil, fmt.Errorf("IPv6 rotation requires an IPv6 subnet with usable host addresses: %s", subnet)
	}

	// Auto-detect interface if not provided
	if interfaceName == "" {
		fmt.Printf("⚠️  WARNING: No interface specified, attempting auto-detection...\n")
		iface, err := getDefaultInterface()
		if err != nil {
			return nil, fmt.Errorf("failed to auto-detect network interface: %v\n"+
				"Please specify interface_name in config.yaml or set NETWORK_INTERFACE environment variable", err)
		}
		interfaceName = iface.Name
		fmt.Printf("✓ Auto-detected interface: %s\n", interfaceName)
		fmt.Printf("⚠️  For production use, please set 'interface_name: \"%s\"' in config.yaml\n\n", interfaceName)
	}

	// Verify the interface exists and is up
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, fmt.Errorf("network interface '%s' not found: %v\n"+
			"Run 'ip link show' to see available interfaces", interfaceName, err)
	}

	if iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("network interface '%s' is down\n"+
			"Run 'ip link set %s up' to enable it", interfaceName, interfaceName)
	}

	// Apply defaults if values are 0 or negative
	if poolSize <= 0 {
		poolSize = 200
	}
	// Reserve the subnet address, gateway and space for the next replacement.
	if hostBits := 128 - ones; hostBits < 63 && uint64(poolSize)+2 >= uint64(1)<<hostBits {
		return nil, fmt.Errorf("subnet %s is too small for a rotating pool of %d addresses", subnet, poolSize)
	}
	if maxUsage <= 0 {
		maxUsage = 100
	}
	if maxAgeMinutes <= 0 {
		maxAgeMinutes = 30
	}

	mgr := &IPv6Manager{
		interfaceName: interfaceName,
		subnet:        ipnet,
		ipPool:        make([]net.IP, 0),
		ipStats:       make(map[string]*IPStats),
		retired:       make(map[string]bool),
		maxUsageCount: maxUsage,
		maxAge:        time.Duration(maxAgeMinutes) * time.Minute,
		rotationStop:  make(chan bool),
	}

	// Check if ndppd is running (warning only, not fatal)
	WarnIfNdppdNotRunning()

	fmt.Printf("✓ IPv6 rotation mode: IP Pool with dynamic rotation\n")
	fmt.Printf("  Interface: %s\n", interfaceName)
	fmt.Printf("  Subnet: %s\n", ipnet.String())
	fmt.Printf("  Pool size: %d IPs\n", poolSize)
	fmt.Printf("  Rotation: Every %d uses or %v\n", mgr.maxUsageCount, mgr.maxAge)
	fmt.Printf("  Initializing IP pool...\n")

	// Pre-populate IP pool
	if err := mgr.populateIPPool(poolSize); err != nil {
		mgr.Stop()
		return nil, fmt.Errorf("failed to populate IP pool: %v", err)
	}

	fmt.Printf("✓ IP pool ready with %d addresses\n", poolSize)

	// Start background rotation goroutine
	go mgr.rotateOldIPs()
	fmt.Printf("✓ Background IP rotation started\n\n")

	return mgr, nil
}

// GetRandomIPv6 returns a random IPv6 address from the pre-populated pool
// This is fast because all IPs are already added to the interface
func (m *IPv6Manager) GetRandomIPv6() (net.IP, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.ipPool) == 0 {
		return nil, fmt.Errorf("IP pool is empty")
	}

	// Round-robin through the pool for even distribution
	ip := m.ipPool[m.poolIndex]
	m.poolIndex = (m.poolIndex + 1) % len(m.ipPool)

	// Update usage statistics
	ipStr := ip.String()
	if stats, exists := m.ipStats[ipStr]; exists {
		stats.usageCount++
		stats.lastUsed = time.Now()
	} else {
		// This shouldn't happen, but handle it gracefully
		m.ipStats[ipStr] = &IPStats{
			usageCount: 1,
			lastUsed:   time.Now(),
			addedAt:    time.Now(),
		}
	}

	return ip, nil
}

// populateIPPool generates and adds a pool of IPs to the interface
// This is done once at startup, so subsequent requests are fast
func (m *IPv6Manager) populateIPPool(size int) error {
	fmt.Printf("  Adding %d IPv6 addresses to interface (this may take 10-30 seconds)...\n", size)

	for i := 0; i < size; i++ {
		ip, err := m.addFreshAddress()
		if err != nil {
			return err
		}

		m.ipPool = append(m.ipPool, ip)

		// Initialize stats for this IP
		m.ipStats[ip.String()] = &IPStats{
			usageCount: 0,
			lastUsed:   time.Now(),
			addedAt:    time.Now(),
		}

		// Progress indicator every 50 IPs
		if (i+1)%50 == 0 {
			fmt.Printf("  Progress: %d/%d IPs added\n", i+1, size)
		}
	}

	return nil
}

// rotateOldIPs runs in background and replaces old/overused IPs with fresh ones
func (m *IPv6Manager) rotateOldIPs() {
	ticker := time.NewTicker(5 * time.Minute) // Check every 5 minutes
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.checkAndRotateIPs()
		case <-m.rotationStop:
			return
		}
	}
}

// checkAndRotateIPs checks all IPs and replaces old/overused ones
func (m *IPv6Manager) checkAndRotateIPs() {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	rotatedCount := 0

	for i, ip := range m.ipPool {
		ipStr := ip.String()
		stats, exists := m.ipStats[ipStr]

		if !exists {
			continue
		}

		// Check if IP should be rotated
		shouldRotate := false

		if stats.usageCount >= m.maxUsageCount {
			shouldRotate = true
		} else if now.Sub(stats.addedAt) >= m.maxAge {
			shouldRotate = true
		}

		if shouldRotate {
			// Generate new IP
			newIP, err := m.addFreshAddress()
			if err != nil {
				fmt.Printf("Warning: failed to add replacement address: %v\n", err)
				continue
			}
			m.retired[ipStr] = true

			// Update pool and stats
			m.ipPool[i] = newIP
			delete(m.ipStats, ipStr)
			m.ipStats[newIP.String()] = &IPStats{
				usageCount: 0,
				lastUsed:   now,
				addedAt:    now,
			}

			rotatedCount++
		}
	}

	m.cleanRetired()
	if rotatedCount > 0 {
		m.totalRotated += int64(rotatedCount)
		fmt.Printf("✓ Rotated %d IPs (%s)\n", rotatedCount, time.Now().Format("15:04:05"))
	}
}

// Keep the subnet and gateway addresses reserved. The kernel also rejects
// addresses that already belong to this or another process.
func (m *IPv6Manager) addFreshAddress() (net.IP, error) {
	base := m.subnet.IP
	gateway := append(net.IP(nil), base...)
	gateway[15] |= 1
	for attempt := 0; attempt < 64; attempt++ {
		ip := append(net.IP(nil), base...)
		for i := 8; i < len(ip); i++ {
			ip[i] |= byte(rand.Intn(256)) &^ m.subnet.Mask[i]
		}
		if ip.Equal(base) || ip.Equal(gateway) {
			continue
		}
		if m.ipStats[ip.String()] != nil || m.retired[ip.String()] {
			continue
		}
		if err := m.assignIPToInterface(ip); err != nil {
			return nil, err
		}
		return ip, nil
	}
	return nil, fmt.Errorf("could not select a fresh address in %s", m.subnet)
}

// assignIPToInterface adds the IP address to the network interface
func (m *IPv6Manager) assignIPToInterface(ip net.IP) error {
	// ip -6 addr add <ip>/128 dev <interface>
	cmd := exec.Command("ip", "-6", "addr", "add", fmt.Sprintf("%s/128", ip.String()), "dev", m.interfaceName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		outputStr := string(output)
		if len(outputStr) > 0 {
			return fmt.Errorf("failed to add IP %s: %v, output: %s", ip.String(), err, outputStr)
		}
		return fmt.Errorf("failed to add IP %s: %v", ip.String(), err)
	}
	return nil
}

// removeIPFromInterface removes the IP address from the network interface
func (m *IPv6Manager) removeIPFromInterface(ip string) error {
	// ip -6 addr del <ip>/128 dev <interface>
	cmd := exec.Command("ip", "-6", "addr", "del", fmt.Sprintf("%s/128", ip), "dev", m.interfaceName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to remove IP: %v, output: %s", err, string(output))
	}
	return nil
}

// Stop stops the IPv6 manager and cleans up the IP pool
func (m *IPv6Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopOnce.Do(func() { close(m.rotationStop) })
	for _, ip := range m.ipPool {
		m.retired[ip.String()] = true
	}
	m.cleanRetired()
	m.ipPool = nil
	m.ipStats = nil
}

func (m *IPv6Manager) cleanRetired() {
	for ip := range m.retired {
		if err := m.removeIPFromInterface(ip); err != nil {
			fmt.Printf("Warning: %v\n", err)
			continue
		}
		delete(m.retired, ip)
	}
}

// GetPoolSize returns the current size of the IP pool
func (m *IPv6Manager) GetPoolSize() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.ipPool)
}

// GetTotalRotated returns the total number of IPs that have been rotated
func (m *IPv6Manager) GetTotalRotated() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalRotated
}
