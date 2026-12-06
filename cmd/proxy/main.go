package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jannik-schroeder/nyxproxy-oss/internal/config"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/https"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/metrics"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/monitoring"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/network"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/socks5"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/version"
)

func main() {
	// Version flag
	showVersion := flag.Bool("version", false, "Show version information")
	flag.Parse()

	// Show version if requested
	if *showVersion {
		fmt.Println("NyxProxy Core", version.GetVersionInfo())
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := config.LoadConfig()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	interfaceName := cfg.Network.InterfaceName
	if interfaceName == "" {
		interfaceName = "auto-detect"
	}
	m := metrics.New(interfaceName)
	var proxy interface {
		Start() error
		Stop() error
	}
	var pool *network.IPv6Manager
	switch cfg.GetProxyType() {
	case "socks5":
		proxy, err = socks5.NewProxyWithMetrics(cfg, m)
		pool = socks5.GetIPv6Manager()
	case "https":
		proxy, err = https.NewProxyWithMetrics(cfg, m)
		pool = https.GetIPv6Manager()
	}
	if err != nil {
		return fmt.Errorf("create proxy: %w", err)
	}
	defer proxy.Stop()

	if cfg.Monitoring.Enabled {
		monitor := monitoring.New(cfg, m, version.GetVersionInfo())
		defer monitor.Stop()
		go func() {
			if err := monitor.Start(); err != nil && err != http.ErrServerClosed {
				log.Printf("Monitoring server error: %v", err)
			}
		}()
	}

	errChan := make(chan error, 1)
	log.Printf("Starting %s proxy on %s:%d", cfg.GetProxyType(), cfg.GetListenAddress(), cfg.GetListenPort())
	go func() { errChan <- proxy.Start() }()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	if pool != nil {
		m.SetIPPoolSize(pool.GetPoolSize())
	}
	for {
		select {
		case <-ctx.Done():
			log.Print("Received shutdown signal")
			return nil
		case err := <-errChan:
			return fmt.Errorf("proxy stopped: %w", err)
		case <-ticker.C:
			if pool != nil {
				m.SetIPsRotated(pool.GetTotalRotated())
			}
		}
	}
}
