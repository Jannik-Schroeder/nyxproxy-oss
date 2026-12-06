package socks5

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armon/go-socks5"
	"github.com/jannik-schroeder/nyxproxy-oss/internal/config"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/metrics"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/network"
)

var ipv6Manager atomic.Pointer[network.IPv6Manager]

type Proxy struct {
	config   *config.ProxyConfig
	server   *socks5.Server
	outbound *network.Outbound
	metrics  *metrics.Metrics
	mu       sync.Mutex
	listener net.Listener
	stopped  bool
}

// Leave hostnames intact for the family-specific dialer so it can try both families.
type dialResolver struct{}

func (dialResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

// createResolver creates a protocol-specific DNS resolver
func createResolver(localAddr net.IP, protocol int) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dnsServers []string
			dnsNetwork := network + "6"
			if protocol == 6 {
				dnsServers = []string{
					"[2001:4860:4860::8888]:53", // Google
					"[2606:4700:4700::1111]:53", // Cloudflare
					"[2620:fe::fe]:53",          // Quad9
				}
			} else {
				dnsNetwork = network + "4"
				dnsServers = []string{
					"8.8.8.8:53", // Google
					"1.1.1.1:53", // Cloudflare
					"9.9.9.9:53", // Quad9
				}
			}

			dialer := &net.Dialer{Timeout: 5 * time.Second}

			if network == "tcp" {
				dialer.LocalAddr = &net.TCPAddr{IP: localAddr}
			} else {
				dialer.LocalAddr = &net.UDPAddr{IP: localAddr}
			}
			for _, dns := range dnsServers {
				conn, err := dialer.DialContext(ctx, dnsNetwork, dns)
				if err == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("all DNS servers failed")
		},
	}
}

// NewProxy creates a new SOCKS5 proxy server
func NewProxy(cfg *config.ProxyConfig) (*Proxy, error) {
	return NewProxyWithMetrics(cfg, metrics.New(cfg.Network.InterfaceName))
}

func NewProxyWithMetrics(cfg *config.ProxyConfig, m *metrics.Metrics) (*Proxy, error) {
	out, err := network.NewOutbound(cfg.Network)
	if err != nil {
		return nil, err
	}
	out.ResolverFor = createResolver
	proxy := &Proxy{config: cfg, outbound: out, metrics: m}
	// Create credentials checker
	creds := socks5.StaticCredentials{
		cfg.GetUsername(): cfg.GetPassword(),
	}

	auth := socks5.UserPassAuthenticator{Credentials: creds}

	conf := &socks5.Config{
		AuthMethods: []socks5.Authenticator{auth},
		Credentials: creds,
		Resolver:    dialResolver{},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			m.RequestStarted()
			conn, err := out.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return m.Upstream(conn), nil
		},
	}

	server, err := socks5.New(conf)
	if err != nil {
		if out.Pool != nil {
			out.Pool.Stop()
		}
		return nil, fmt.Errorf("failed to create SOCKS5 server: %v", err)
	}

	ipv6Manager.Store(out.Pool)
	proxy.server = server
	return proxy, nil
}

// Start starts the SOCKS5 proxy server
func (p *Proxy) Start() error {
	addr := net.JoinHostPort(p.config.GetListenAddress(), strconv.Itoa(p.config.GetListenPort()))
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return p.Serve(l)
}

func (p *Proxy) Serve(l net.Listener) error {
	defer l.Close()
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return net.ErrClosed
	}
	p.listener = l
	p.mu.Unlock()
	return p.server.Serve(metrics.ClientListener{Listener: l, Metrics: p.metrics})
}

func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	var err error
	if p.listener != nil {
		err = p.listener.Close()
	}
	if p.outbound.Pool != nil {
		p.outbound.Pool.Stop()
	}
	return err
}

func GetIPv6Manager() *network.IPv6Manager { return ipv6Manager.Load() }
