package https

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/jannik-schroeder/nyxproxy-oss/internal/config"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/metrics"
	"github.com/jannik-schroeder/nyxproxy-oss/pkg/network"
)

var ipv6Manager atomic.Pointer[network.IPv6Manager]

// sensitiveHeaders contains all headers that should be removed for privacy
var sensitiveHeaders = []string{
	"X-Forwarded-For",
	"X-Real-IP",
	"Forwarded",
	"Via",
	"Client-IP",
	"Proxy-Client-IP",
	"WL-Proxy-Client-IP",
	"HTTP_X_FORWARDED_FOR",
	"HTTP_X_FORWARDED",
	"HTTP_X_CLUSTER_CLIENT_IP",
	"HTTP_FORWARDED_FOR",
	"HTTP_FORWARDED",
	"HTTP_VIA",
	"REMOTE_ADDR",
	"Proxy-Connection",
	"Connection",
	"Upgrade-Insecure-Requests",
	"DNT",
	"Cache-Control",
}

// debugLog prints debug messages based on debug level
func (p *Proxy) debugLog(level int, format string, args ...interface{}) {
	if p.config.GetDebugLevel() >= level {
		fmt.Printf(format+"\n", args...)
	}
}

// sanitizeHeaders removes sensitive information from headers
func sanitizeHeaders(headers http.Header) http.Header {
	clean := make(http.Header)
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "proxy-connection", "connection", "keep-alive", "proxy-authenticate",
			"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		default:
			clean[k] = v
		}
	}
	return clean
}

// Proxy represents an HTTPS proxy server
type Proxy struct {
	config     *config.ProxyConfig
	httpServer *http.Server
	outbound   *network.Outbound
	metrics    *metrics.Metrics
}

func NewProxy(cfg *config.ProxyConfig) (*Proxy, error) {
	return NewProxyWithMetrics(cfg, metrics.New(cfg.Network.InterfaceName))
}

func NewProxyWithMetrics(cfg *config.ProxyConfig, m *metrics.Metrics) (*Proxy, error) {
	out, err := network.NewOutbound(cfg.Network)
	if err != nil {
		return nil, err
	}
	p := &Proxy{config: cfg, outbound: out, metrics: m}
	p.httpServer = &http.Server{
		Addr:    net.JoinHostPort(cfg.GetListenAddress(), strconv.Itoa(cfg.GetListenPort())),
		Handler: p,
	}
	ipv6Manager.Store(out.Pool)
	return p, nil
}

func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := p.outbound.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return p.metrics.Upstream(conn), nil
}

// checkAuth verifies the proxy authentication
func (p *Proxy) checkAuth(r *http.Request) bool {
	auth := r.Header.Get("Proxy-Authorization")
	if auth == "" {
		return false
	}

	const prefix = "Basic "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(auth[len(prefix):])
	if err != nil {
		return false
	}

	credentials := strings.SplitN(string(decoded), ":", 2)
	if len(credentials) != 2 {
		return false
	}

	return credentials[0] == p.config.GetUsername() && credentials[1] == p.config.GetPassword()
}

// requireAuth sends a proxy authentication required response
func (p *Proxy) requireAuth(w http.ResponseWriter) {
	w.Header().Set("Proxy-Authenticate", "Basic realm=\"NyxProxy\"")
	http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
}

// ServeHTTP implements the http.Handler interface
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Check authentication first
	if !p.checkAuth(r) {
		p.requireAuth(w)
		return
	}

	p.metrics.RequestStarted()
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
	} else {
		p.handleHTTP(w, r)
	}
}

// bodyReader wraps an io.Reader with privacy features
type bodyReader struct {
	r       io.Reader
	localIP net.IP
	buf     []byte
}

func (br *bodyReader) Read(p []byte) (n int, err error) {
	n, err = br.r.Read(p)
	if err != nil || n == 0 {
		return n, err
	}

	if isTextData(p[:n]) {
		copy(br.buf, p[:n])
		content := sanitizeContent(string(br.buf[:n]), br.localIP)
		return copy(p, content), nil
	}

	return n, nil
}

// privacyConn wraps a net.Conn to ensure privacy
type privacyConn struct {
	net.Conn
	localIP net.IP
	buf     []byte
}

func newPrivacyConn(conn net.Conn, localIP net.IP) *privacyConn {
	return &privacyConn{
		Conn:    conn,
		localIP: localIP,
		buf:     make([]byte, 32*1024),
	}
}

func (pc *privacyConn) Read(b []byte) (n int, err error) {
	n, err = pc.Conn.Read(b)
	if err != nil || n == 0 {
		return n, err
	}

	if isTextData(b[:n]) {
		copy(pc.buf, b[:n])
		content := sanitizeContent(string(pc.buf[:n]), pc.localIP)
		return copy(b, content), nil
	}

	return n, nil
}

func (pc *privacyConn) Write(b []byte) (n int, err error) {
	if len(b) == 0 {
		return 0, nil
	}

	if isTextData(b) {
		content := sanitizeContent(string(b), pc.localIP)
		data := []byte(content)

		// Write in smaller chunks
		remaining := len(data)
		written := 0
		for remaining > 0 {
			size := remaining
			if size > 8192 { // 8KB chunks
				size = 8192
			}
			w, err := pc.Conn.Write(data[written : written+size])
			if err != nil {
				if written > 0 {
					return written, nil
				}
				return 0, err
			}
			written += w
			remaining -= w
		}
		return len(b), nil
	}

	return pc.Conn.Write(b)
}

func (pc *privacyConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: pc.localIP}
}

// privacyReader wraps an io.Reader with privacy features
type privacyReader struct {
	r       io.Reader
	localIP net.IP
	buf     []byte
}

func (pr *privacyReader) Read(p []byte) (n int, err error) {
	n, err = pr.r.Read(p)
	if err != nil || n == 0 {
		return n, err
	}

	if isTextData(p[:n]) {
		copy(pr.buf, p[:n])
		content := sanitizeContent(string(pr.buf[:n]), pr.localIP)
		return copy(p, content), nil
	}

	return n, nil
}

// sanitizeContent removes sensitive information from text content
func sanitizeContent(content string, localIP net.IP) string {
	// Remove IP addresses except our local IP
	ipv4Regex := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	content = ipv4Regex.ReplaceAllStringFunc(content, func(ip string) string {
		if ip == localIP.String() {
			return ip
		}
		return "0.0.0.0"
	})

	ipv6Regex := regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b`)
	content = ipv6Regex.ReplaceAllStringFunc(content, func(ip string) string {
		if ip == localIP.String() {
			return ip
		}
		return "::1"
	})

	// Remove headers
	for _, header := range sensitiveHeaders {
		pattern := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(header) + `:[^\r\n]*\r?\n?`)
		content = pattern.ReplaceAllString(content, "")
	}

	return content
}

// simpleConn wraps a net.Conn with basic privacy features
type simpleConn struct {
	net.Conn
	localIP net.IP
}

func (sc *simpleConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: sc.localIP}
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	p.debugLog(2, "Handling HTTP request: %s %s", r.Method, r.URL)

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if !outReq.URL.IsAbs() {
		outReq.URL.Scheme = "http"
		outReq.URL.Host = r.Host
	}
	outReq.Header = sanitizeHeaders(r.Header)
	transport := &http.Transport{
		DialContext:        p.dial,
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, v := range sanitizeHeaders(resp.Header) {
		w.Header()[k] = v
	}

	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// handleConnect handles HTTPS CONNECT tunneling
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	p.debugLog(2, "Handling CONNECT request: %s", r.Host)

	targetConn, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		p.debugLog(1, "Failed to connect to %s: %v", r.Host, err)
		http.Error(w, "Failed to connect", http.StatusBadGateway)
		return
	}
	defer targetConn.Close()

	clientConn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "Failed to hijack", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}

	done := make(chan bool, 2)
	go func() {
		io.Copy(targetConn, buffered.Reader)
		targetConn.(interface{ CloseWrite() error }).CloseWrite()
		done <- true
	}()
	go func() {
		io.Copy(clientConn, targetConn)
		clientConn.(interface{ CloseWrite() error }).CloseWrite()
		done <- true
	}()

	<-done
	<-done
}

// Start starts the HTTPS proxy server
func (p *Proxy) Start() error {
	listener, err := net.Listen("tcp", p.httpServer.Addr)
	if err != nil {
		return err
	}
	return p.Serve(listener)
}

func (p *Proxy) Serve(listener net.Listener) error {
	return p.httpServer.Serve(metrics.ClientListener{Listener: listener, Metrics: p.metrics})
}

func (p *Proxy) Stop() error {
	err := p.httpServer.Close()
	if p.outbound.Pool != nil {
		p.outbound.Pool.Stop()
	}
	return err
}

func GetIPv6Manager() *network.IPv6Manager { return ipv6Manager.Load() }

// isTextData checks if the data appears to be text
func isTextData(data []byte) bool {
	// Quick check for common HTTP headers
	if bytes.Contains(data, []byte("HTTP/")) ||
		bytes.Contains(data, []byte(": ")) ||
		bytes.Contains(data, []byte("Content-")) {
		return true
	}

	// Check if data is mostly printable characters
	printable := 0
	for _, b := range data {
		if b >= 32 && b <= 126 || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(data)) > 0.85
}
