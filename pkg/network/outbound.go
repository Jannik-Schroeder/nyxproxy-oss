package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jannik-schroeder/nyxproxy-oss/internal/config"
)

// Outbound selects a source address on the configured interface for each TCP connection.
type Outbound struct {
	settings config.NetworkSettings
	families []int
	Pool     *IPv6Manager
	// ResolverFor optionally supplies a source-bound DNS resolver.
	ResolverFor func(net.IP, int) *net.Resolver
}

func NewOutbound(settings config.NetworkSettings) (*Outbound, error) {
	out := &Outbound{settings: settings}
	if settings.RotateIPv6 {
		if !settings.IPv6Enabled || settings.IPv6Subnet == "" {
			return nil, fmt.Errorf("IPv6 rotation requires ipv6_enabled and ipv6_subnet")
		}
		var err error
		out.Pool, err = NewIPv6Manager(settings.InterfaceName, settings.IPv6Subnet, settings.IPv6PoolSize, settings.IPv6MaxUsage, settings.IPv6MaxAge)
		if err != nil {
			return nil, err
		}
	}
	var failures []error
	for _, family := range []int{4, 6} {
		if (family == 4 && !settings.IPv4Enabled) || (family == 6 && !settings.IPv6Enabled) {
			continue
		}
		if _, err := GetOutboundIP(settings.InterfaceName, family); err != nil && !(family == 6 && out.Pool != nil) {
			failures = append(failures, err)
			continue
		}
		out.families = append(out.families, family)
	}
	if len(out.families) == 0 {
		return nil, fmt.Errorf("no usable outbound address: %v", failures)
	}
	return out, nil
}

func (o *Outbound) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	literal := net.ParseIP(host)
	var failures []error
	for _, family := range o.families {
		if literal != nil && (literal.To4() != nil) != (family == 4) {
			continue
		}
		conn, err := o.dialFamily(ctx, addr, family)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		failures = append(failures, err)
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("address family unavailable for %s", addr)
	}
	return nil, errors.Join(failures...)
}

func (o *Outbound) dialFamily(ctx context.Context, address string, family int) (net.Conn, error) {
	var local net.IP
	var err error
	if family == 6 && o.Pool != nil {
		local, err = o.Pool.GetRandomIPv6()
	} else {
		local, err = GetOutboundIP(o.settings.InterfaceName, family)
	}
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: local}, Timeout: 30 * time.Second}
	if o.ResolverFor != nil {
		dialer.Resolver = o.ResolverFor(local, family)
	}
	return dialer.DialContext(ctx, fmt.Sprintf("tcp%d", family), address)
}
