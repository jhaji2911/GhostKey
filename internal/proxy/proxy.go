// Package proxy implements the GhostKey transparent MITM proxy.
//
// The proxy intercepts both plain HTTP and HTTPS (via CONNECT) traffic from AI agents,
// rewrites GHOST:: placeholder tokens with real credentials, and forwards the request
// to the upstream server — all transparently.
//
// Security properties:
//   - The AI agent only ever sees ghost tokens in its environment, logs, and context.
//   - A ghost token is redeemed only for the hosts its policy names, only in the parts
//     of the request it allows, and only over HTTPS. Anything else is refused with 403.
//   - Real credentials echoed back by a server are replaced with their ghost tokens
//     before the agent reads the response, including in streamed responses.
//   - Only hosts that some token is bound to are decrypted. Everything else passes
//     through as an opaque TLS tunnel, so GhostKey never sees that traffic.
//   - Every substitution, block and scrub is recorded in the hash-chained audit log.
//
// Limitations (documented honestly):
//   - An attacker with OS-level access to this process can read real credentials.
//   - The GhostKey binary itself must be trusted.
//   - Connections are proxied as HTTP/1.1; HTTP/2, gRPC and WebSockets are not intercepted.
//   - Request bodies larger than 10 MB are not inspected for ghost tokens.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/jhaji2911/ghostkey/internal/audit"
	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/policy"
	"github.com/jhaji2911/ghostkey/internal/vault"
)

// Proxy is the core GhostKey MITM proxy server.
type Proxy struct {
	cfg             *config.Config
	vault           vault.Vault
	ca              *CAManager
	auditor         *audit.Auditor
	logger          *zap.Logger
	server          *http.Server
	upstreamTLSConf *tls.Config // nil uses system defaults; override in tests
	dialer          net.Dialer
}

// New creates a Proxy with the given dependencies.
func New(cfg *config.Config, v vault.Vault, ca *CAManager, a *audit.Auditor, logger *zap.Logger) *Proxy {
	p := &Proxy{
		cfg:     cfg,
		vault:   v,
		ca:      ca,
		auditor: a,
		logger:  logger,
	}
	p.server = &http.Server{
		Addr:         cfg.Proxy.ListenAddr,
		Handler:      p,
		ReadTimeout:  time.Duration(cfg.Proxy.ReadTimeout) * time.Second,
		WriteTimeout: time.Duration(cfg.Proxy.WriteTimeout) * time.Second,
	}
	return p
}

// Start begins accepting proxy connections. It blocks until the server is stopped.
func (p *Proxy) Start() error {
	p.logger.Info("ghostkey proxy starting", zap.String("addr", p.cfg.Proxy.ListenAddr))
	if err := p.server.ListenAndServe(); err != http.ErrServerClosed {
		return fmt.Errorf("proxy: listen: %w", err)
	}
	return nil
}

// Shutdown gracefully stops the proxy, waiting for in-flight requests to complete.
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.logger.Info("ghostkey proxy shutting down")
	return p.server.Shutdown(ctx)
}

// ServeHTTP dispatches to handleCONNECT (HTTPS) or handleHTTP (plain HTTP).
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleCONNECT(w, r)
	} else {
		p.handleHTTP(w, r)
	}
}

// shouldIntercept reports whether TLS to host is decrypted. Only hosts that some
// registered token is bound to are intercepted, unless proxy.inspect_all is on.
func (p *Proxy) shouldIntercept(host string) bool {
	if p.cfg.Proxy.InspectAll {
		return true
	}
	return policy.MatchesAny(host, policy.Hosts(p.vault.ListGhosts(), p.vault.Policies()))
}

// handleCONNECT handles an HTTPS tunnel request from the agent.
//
// For hosts a token is bound to, it decrypts the session with a leaf certificate from
// the local CA and processes each HTTP/1.1 request:
//  1. Redeem ghost tokens the policy allows, or refuse the request with 403.
//  2. Forward to the real upstream over verified TLS.
//  3. Stream the response back with real credentials replaced by ghost tokens.
//  4. Record what happened in the audit log.
//
// Every other host gets an opaque TCP tunnel: no decryption, no inspection.
func (p *Proxy) handleCONNECT(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	host = ensureDefaultPort(host, "443")

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	if !p.shouldIntercept(host) {
		p.tunnel(w, hijacker, host)
		return
	}

	// Send 200 before hijacking — this is the CONNECT tunnel established signal.
	w.WriteHeader(http.StatusOK)
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		p.logger.Error("proxy: hijack", zap.String("host", host), zap.Error(err))
		return
	}
	defer func() { _ = conn.Close() }()
	// Flush any bytes buffered by the ResponseWriter (the 200 status line)
	// before we hand the raw conn to the TLS layer.
	if err := brw.Flush(); err != nil {
		p.logger.Error("proxy: flush hijack buffer", zap.Error(err))
		return
	}

	// Get a short-lived leaf cert for this hostname.
	leafCert, err := p.ca.CertForHost(hostWithoutPort(host))
	if err != nil {
		p.logger.Error("proxy: leaf cert", zap.String("host", host), zap.Error(err))
		return
	}

	// Agent-side TLS: the agent connects to GhostKey and trusts our CA.
	agentTLS := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err := agentTLS.Handshake(); err != nil {
		p.logger.Debug("proxy: agent TLS handshake", zap.String("host", host), zap.Error(err))
		return
	}
	defer func() { _ = agentTLS.Close() }()

	// Server-side TLS: GhostKey connects to the real upstream and verifies it.
	upConf := &tls.Config{
		ServerName: hostWithoutPort(host),
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}
	if p.upstreamTLSConf != nil {
		upConf.InsecureSkipVerify = p.upstreamTLSConf.InsecureSkipVerify //nolint:gosec
		upConf.RootCAs = p.upstreamTLSConf.RootCAs
		upConf.CurvePreferences = p.upstreamTLSConf.CurvePreferences
	}
	if p.cfg.Proxy.RequirePQ {
		upConf.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	var upstream *tls.Conn
	kex := ""
	dial := func() error {
		if upstream != nil {
			_ = upstream.Close()
		}
		c, err := tls.DialWithDialer(&p.dialer, "tcp", host, upConf)
		upstream = c
		if err == nil {
			kex = c.ConnectionState().CurveID.String()
		}
		return err
	}
	if err := dial(); err != nil {
		p.logger.Error("proxy: upstream dial", zap.String("host", host), zap.Error(err))
		if p.cfg.Proxy.RequirePQ {
			// Most likely the host can't do post-quantum key exchange. Tell the agent why
			// instead of dropping the connection.
			p.refuseAll(agentTLS, host, "the API host does not support post-quantum key exchange and require_pq is on")
		}
		return
	}
	defer func() { _ = upstream.Close() }()
	// One reader for the life of the upstream connection, so bytes read ahead for
	// one response are not lost to the next.
	upReader := bufio.NewReader(upstream)

	agentReader := bufio.NewReader(agentTLS)
	for {
		req, readErr := http.ReadRequest(agentReader)
		if readErr != nil {
			if readErr != io.EOF {
				p.logger.Debug("proxy: read request", zap.String("host", host), zap.Error(readErr))
			}
			return
		}
		req.URL.Host = host
		req.URL.Scheme = "https"

		rewritten, reqEvts, rwErr := RewriteRequest(req, p.vault, Target{Host: host, Secure: true})
		if rwErr != nil {
			var blocked *BlockedError
			if errors.As(rwErr, &blocked) {
				p.block(req, blocked, kex)
				if err := blockedResponse(req, blocked).Write(agentTLS); err != nil {
					return
				}
				continue
			}
			p.logger.Error("proxy: rewrite request", zap.Error(rwErr))
			return
		}
		// Ask for an uncompressed body so the response can be scrubbed as it streams.
		rewritten.Header.Set("Accept-Encoding", "identity")

		if writeErr := rewritten.Write(upstream); writeErr != nil {
			p.logger.Error("proxy: write upstream", zap.Error(writeErr))
			return
		}

		resp, respErr := http.ReadResponse(upReader, rewritten)
		if respErr != nil {
			p.logger.Error("proxy: read response", zap.Error(respErr))
			return
		}

		resp, respEvts := RewriteResponse(resp, p.vault, func(n int) { p.scrubbed(req, host, n, kex) })

		// Audit BEFORE writing the response to the client so the log entry is
		// durable by the time client.Do() returns (avoids a race in tests and
		// ensures events are recorded even if the write-back fails).
		all := append(reqEvts, respEvts...)
		p.emitAudit(req, host, all, kex)

		writeErr := resp.Write(agentTLS)
		_ = resp.Body.Close()
		if writeErr != nil {
			p.logger.Debug("proxy: write agent", zap.Error(writeErr))
			return
		}
		if resp.Close {
			// Upstream closed its side; reconnect before the agent's next request.
			if err := dial(); err != nil {
				return
			}
			upReader = bufio.NewReader(upstream)
		}
	}
}

// tunnel splices the agent and the upstream together without decrypting anything.
func (p *Proxy) tunnel(w http.ResponseWriter, hijacker http.Hijacker, host string) {
	upstream, err := p.dialer.Dial("tcp", host)
	if err != nil {
		p.logger.Debug("proxy: tunnel dial", zap.String("host", host), zap.Error(err))
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer func() { _ = upstream.Close() }()

	w.WriteHeader(http.StatusOK)
	conn, brw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if err := brw.Flush(); err != nil {
		return
	}
	// Bytes the agent sent right after CONNECT may already sit in the buffer.
	if n := brw.Reader.Buffered(); n > 0 {
		pending, _ := brw.Peek(n)
		if _, err := upstream.Write(pending); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
}

// handleHTTP forwards plain HTTP requests. Ghost tokens are only redeemed here when a
// token's policy sets allow_http, since anything sent over plain HTTP can be read on
// the network.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	rewritten, reqEvts, err := RewriteRequest(r, p.vault, Target{Host: r.Host, Secure: false})
	if err != nil {
		var blocked *BlockedError
		if errors.As(err, &blocked) {
			p.block(r, blocked, "")
			writeBlocked(w, blocked)
			return
		}
		p.logger.Error("proxy: rewrite HTTP request", zap.Error(err))
		http.Error(w, "internal proxy error", http.StatusInternalServerError)
		return
	}

	// Sanitize request for forwarding
	rewritten.RequestURI = ""
	if rewritten.URL.Scheme == "" {
		rewritten.URL.Scheme = "http"
	}
	if rewritten.URL.Host == "" {
		rewritten.URL.Host = r.Host
	}
	rewritten.Header.Set("Accept-Encoding", "identity")

	rp := &httputil.ReverseProxy{
		Director: func(*http.Request) {}, // already configured above
		ModifyResponse: func(resp *http.Response) error {
			_, respEvts := RewriteResponse(resp, p.vault, func(n int) { p.scrubbed(r, r.Host, n, "") })
			p.emitAudit(r, r.Host, append(reqEvts, respEvts...), "")
			return nil
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, e error) {
			p.logger.Error("proxy: HTTP reverse proxy", zap.Error(e))
			http.Error(rw, "bad gateway", http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, rewritten)
}

// refuseAll answers every request on an agent connection with a 403, for when the
// upstream can't be reached on the required terms.
func (p *Proxy) refuseAll(agentTLS *tls.Conn, host, reason string) {
	r := bufio.NewReader(agentTLS)
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		b := &BlockedError{GhostToken: "(any)", Location: "connection", Host: host, Reason: reason}
		p.block(req, b, "")
		if blockedResponse(req, b).Write(agentTLS) != nil {
			return
		}
	}
}

// block records a refused request.
func (p *Proxy) block(req *http.Request, b *BlockedError, kex string) {
	p.logger.Warn("proxy: blocked credential use",
		zap.String("ghost", b.GhostToken), zap.String("host", b.Host),
		zap.String("location", b.Location), zap.String("reason", b.Reason))
	p.auditor.Log(audit.Event{
		EventType:   audit.EventBlocked,
		GhostTokens: []string{b.GhostToken},
		Upstream:    b.Host,
		Method:      req.Method,
		Path:        req.URL.Path,
		Locations:   []string{b.Location},
		Reason:      b.Reason,
		Kex:         kex,
	})
}

// scrubbed records real credentials removed from a response body.
func (p *Proxy) scrubbed(req *http.Request, host string, n int, kex string) {
	p.auditor.Log(audit.Event{
		EventType: audit.EventScrub,
		Upstream:  host,
		Method:    req.Method,
		Path:      req.URL.Path,
		Locations: []string{"resp:body"},
		Rewrites:  n,
		Reason:    "real credential echoed by the server was replaced with its ghost token",
		Kex:       kex,
	})
}

func blockedBody(b *BlockedError) []byte {
	body, _ := json.Marshal(map[string]any{"error": map[string]string{
		"type":    "ghostkey_blocked",
		"message": "GhostKey refused to send " + b.GhostToken + " to " + hostWithoutPort(b.Host) + ": " + b.Reason + ".",
		"token":   b.GhostToken,
		"host":    hostWithoutPort(b.Host),
	}})
	return body
}

func blockedResponse(req *http.Request, b *BlockedError) *http.Response {
	body := blockedBody(b)
	return &http.Response{
		StatusCode:    http.StatusForbidden,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Content-Type": {"application/json"}, "X-Ghostkey-Blocked": {"1"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(string(body))),
	}
}

func writeBlocked(w http.ResponseWriter, b *BlockedError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Ghostkey-Blocked", "1")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(blockedBody(b))
}

// emitAudit logs an interception event with ghost tokens (never real tokens).
func (p *Proxy) emitAudit(req *http.Request, upstream string, rewrites []RewriteEvent, kex string) {
	ghosts := make([]string, 0, len(rewrites))
	locs := make([]string, 0, len(rewrites))
	seen := make(map[string]bool, len(rewrites))
	for _, e := range rewrites {
		if !seen[e.GhostToken] {
			ghosts = append(ghosts, e.GhostToken)
			seen[e.GhostToken] = true
		}
		locs = append(locs, e.Location)
	}
	p.auditor.Log(audit.Event{
		EventType:   audit.EventIntercept,
		GhostTokens: ghosts,
		Upstream:    upstream,
		Method:      req.Method,
		Path:        req.URL.Path,
		Locations:   locs,
		Rewrites:    len(rewrites),
		Kex:         kex,
	})
}

// hostWithoutPort strips the port from a host:port string.
func hostWithoutPort(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

// ensureDefaultPort appends defaultPort if host has no port component.
func ensureDefaultPort(host, defaultPort string) string {
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + defaultPort
}
