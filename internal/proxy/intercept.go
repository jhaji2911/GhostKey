package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/jhaji2911/ghostkey/internal/policy"
	"github.com/jhaji2911/ghostkey/internal/vault"
)

// maxBodyInspectSize is the maximum request body size that will be inspected for ghost tokens.
// Larger bodies are passed through unmodified to avoid unbounded memory use.
const maxBodyInspectSize = 10 * 1024 * 1024 // 10 MB

// minScrubLength is the shortest real credential the response scrubber looks for.
// Shorter values would match ordinary text and corrupt responses.
const minScrubLength = 8

// RewriteEvent records a single token substitution. The real token is intentionally
// absent — this struct is only used for audit logging.
type RewriteEvent struct {
	// Location describes where the token was found, e.g.:
	//   "header:Authorization", "body", "url:query:api_key", "url:path"
	Location string
	// GhostToken is the ghost token that was replaced.
	GhostToken string
}

// BlockedError means a request tried to redeem a ghost token somewhere its policy
// forbids. The request must not be forwarded.
type BlockedError struct {
	GhostToken string
	Location   string
	Host       string
	Reason     string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("ghostkey: blocked %s at %s for %s: %s", e.GhostToken, e.Location, e.Host, e.Reason)
}

// Target describes where a request is going, for policy checks.
type Target struct {
	Host   string // host or host:port
	Secure bool   // true for HTTPS
}

// RewriteRequest replaces ghost tokens in an outbound request with real credentials,
// but only where each token's policy allows: the right host, the right part of the
// request, and HTTPS unless the policy says otherwise. If any registered token would
// be redeemed somewhere it isn't allowed, nothing is rewritten and a *BlockedError
// is returned.
//
// It inspects the URL path, query parameters, headers and body. The original request
// is not modified.
func RewriteRequest(req *http.Request, v vault.Vault, t Target) (*http.Request, []RewriteEvent, error) {
	explicit := v.Policies()
	check := func(ghost, loc string) error {
		p, src := policy.Resolve(ghost, explicit)
		switch {
		case src == policy.SourceNone:
			return &BlockedError{ghost, loc, t.Host, "no policy binds this token to any host"}
		case !p.AllowsHost(t.Host):
			return &BlockedError{ghost, loc, t.Host, "host is not in the token's policy"}
		case !p.AllowsLocation(loc):
			return &BlockedError{ghost, loc, t.Host, "token is not allowed in the " + policy.LocationPart(loc)}
		case !t.Secure && !p.AllowHTTP:
			return &BlockedError{ghost, loc, t.Host, "refusing to send a credential over plain HTTP"}
		}
		return nil
	}

	var events []RewriteEvent
	out := req.Clone(req.Context())

	// --- URL query parameters ---
	q := out.URL.Query()
	queryChanged := false
	for key, vals := range q {
		for i, val := range vals {
			rewritten, evts, err := rewriteString(val, v, "url:query:"+key, check)
			if err != nil {
				return nil, nil, err
			}
			if len(evts) > 0 {
				q[key][i] = rewritten
				events = append(events, evts...)
				queryChanged = true
			}
		}
	}
	if queryChanged {
		out.URL.RawQuery = q.Encode()
	}

	// --- URL path ---
	rewritten, evts, err := rewriteString(out.URL.Path, v, "url:path", check)
	if err != nil {
		return nil, nil, err
	}
	if len(evts) > 0 {
		out.URL.Path = rewritten
		out.URL.RawPath = ""
		events = append(events, evts...)
	}

	// --- Headers ---
	// Scrub proxy control headers unconditionally.
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")

	for hdr, vals := range out.Header {
		if isHopByHopHeader(hdr) {
			continue
		}
		for i, val := range vals {
			rewritten, evts, err := rewriteString(val, v, "header:"+hdr, check)
			if err != nil {
				return nil, nil, err
			}
			if len(evts) > 0 {
				out.Header[hdr][i] = rewritten
				events = append(events, evts...)
			}
		}
	}

	// --- Body ---
	if out.Body != nil && out.Body != http.NoBody {
		bodyEvents, newBody, newLen, err := rewriteBody(out.Body, out.Header.Get("Content-Encoding"), v, check)
		if err != nil {
			return nil, nil, err
		}
		out.Body = io.NopCloser(newBody)
		if len(bodyEvents) > 0 {
			out.ContentLength = int64(newLen)
			out.Header.Set("Content-Length", fmt.Sprintf("%d", newLen))
			events = append(events, bodyEvents...)
		}
	}

	return out, events, nil
}

// RewriteResponse scrubs real credentials out of a response before the agent sees it,
// replacing each with its ghost token. Some APIs echo the Authorization header in
// error bodies; without this, the agent would read the real key.
//
// Headers are scrubbed in place. The body is wrapped in a streaming scrubber, so
// server-sent events and other streamed responses keep flowing without buffering.
// onScrub, if set, is called once with the number of body replacements after the
// body is closed.
func RewriteResponse(resp *http.Response, v vault.Vault, onScrub func(n int)) (*http.Response, []RewriteEvent) {
	pairs := secretPairs(v)
	if len(pairs) == 0 {
		return resp, nil
	}

	var events []RewriteEvent
	for hdr, vals := range resp.Header {
		for i, val := range vals {
			if out, n := scrubString(val, pairs); n > 0 {
				resp.Header[hdr][i] = out
				events = append(events, RewriteEvent{Location: "resp:header:" + hdr, GhostToken: "(scrubbed)"})
			}
		}
	}

	if resp.Body == nil || resp.Body == http.NoBody || !bodyAllowed(resp) {
		return resp, events
	}

	body := resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		gr, err := gzip.NewReader(body)
		if err != nil {
			// Not valid gzip after all; pass through as-is.
			return resp, events
		}
		orig := resp.Body
		body = readCloser{gr, func() error { _ = gr.Close(); return orig.Close() }}
		resp.Header.Del("Content-Encoding")
	default:
		// The proxy asks upstream for identity encoding, so this is rare. A body in an
		// encoding we can't decode is passed through unscrubbed.
		return resp, events
	}

	resp.Body = newScrubReader(body, pairs, onScrub)
	// Ghost tokens and real keys differ in length, so the length is no longer known.
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	if resp.ProtoAtLeast(1, 1) {
		resp.TransferEncoding = []string{"chunked"}
	}
	return resp, events
}

func bodyAllowed(resp *http.Response) bool {
	if resp.Request != nil && resp.Request.Method == http.MethodHead {
		return false
	}
	switch {
	case resp.StatusCode >= 100 && resp.StatusCode < 200, resp.StatusCode == http.StatusNoContent, resp.StatusCode == http.StatusNotModified:
		return false
	}
	return true
}

type readCloser struct {
	io.Reader
	close func() error
}

func (r readCloser) Close() error { return r.close() }

// secretPair is a real credential and the ghost token that stands in for it.
type secretPair struct {
	real  []byte
	ghost []byte
}

// secretPairs returns every resolvable real credential, longest first so a secret
// that contains another is replaced whole.
func secretPairs(v vault.Vault) []secretPair {
	var pairs []secretPair
	for _, g := range v.ListGhosts() {
		if real, ok := v.Resolve(g); ok && len(real) >= minScrubLength {
			pairs = append(pairs, secretPair{real: []byte(real), ghost: []byte(g)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return len(pairs[i].real) > len(pairs[j].real) })
	return pairs
}

func scrubString(s string, pairs []secretPair) (string, int) {
	n := 0
	for _, p := range pairs {
		if c := strings.Count(s, string(p.real)); c > 0 {
			s = strings.ReplaceAll(s, string(p.real), string(p.ghost))
			n += c
		}
	}
	return s, n
}

// scrubReader replaces real credentials with ghost tokens in a stream. It holds back
// the last (longest secret − 1) bytes of each chunk, so a secret split across two
// reads is still caught, and releases everything else immediately.
type scrubReader struct {
	src     io.ReadCloser
	pairs   []secretPair
	first   [256]bool // first bytes of any secret, to skip quickly
	keep    int
	chunk   []byte
	buf     []byte // unprocessed input
	out     []byte // processed output not yet returned
	eof     bool
	count   int
	onScrub func(int)
	closed  bool
}

func newScrubReader(src io.ReadCloser, pairs []secretPair, onScrub func(int)) *scrubReader {
	r := &scrubReader{src: src, pairs: pairs, onScrub: onScrub, chunk: make([]byte, 32*1024)}
	for _, p := range pairs {
		r.first[p.real[0]] = true
		if len(p.real)-1 > r.keep {
			r.keep = len(p.real) - 1
		}
	}
	return r
}

func (r *scrubReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.eof && len(r.buf) == 0 {
			return 0, io.EOF
		}
		if !r.eof {
			n, err := r.src.Read(r.chunk)
			r.buf = append(r.buf, r.chunk[:n]...)
			if err == io.EOF {
				r.eof = true
			} else if err != nil {
				return 0, err
			}
		}
		r.process()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// process moves every byte that can no longer be part of an unseen secret from buf to out.
func (r *scrubReader) process() {
	safe := len(r.buf)
	if !r.eof {
		safe -= r.keep
	}
	i := 0
	for i < safe {
		if r.first[r.buf[i]] {
			if p, ok := r.matchAt(i); ok {
				r.out = append(r.out, p.ghost...)
				i += len(p.real)
				r.count++
				continue
			}
		}
		// Copy the run of bytes that can't start a secret in one go.
		j := i + 1
		for j < safe && !r.first[r.buf[j]] {
			j++
		}
		r.out = append(r.out, r.buf[i:j]...)
		i = j
	}
	r.buf = append(r.buf[:0], r.buf[i:]...)
}

func (r *scrubReader) matchAt(i int) (secretPair, bool) {
	for _, p := range r.pairs {
		if bytes.HasPrefix(r.buf[i:], p.real) {
			return p, true
		}
	}
	return secretPair{}, false
}

func (r *scrubReader) Close() error {
	err := r.src.Close()
	if !r.closed {
		r.closed = true
		if r.onScrub != nil && r.count > 0 {
			r.onScrub(r.count)
		}
	}
	return err
}

// rewriteString replaces registered GHOST:: tokens in s with their real values, after
// check approves each one. Unregistered tokens are left as they are.
func rewriteString(s string, v vault.Vault, location string, check func(ghost, loc string) error) (string, []RewriteEvent, error) {
	var events []RewriteEvent
	var b strings.Builder
	b.Grow(len(s))

	remaining := s
	for {
		loc := vault.GhostTokenScanRE.FindStringIndex(remaining)
		if loc == nil {
			b.WriteString(remaining)
			break
		}
		b.WriteString(remaining[:loc[0]])
		ghost := remaining[loc[0]:loc[1]]
		if real, ok := v.Resolve(ghost); ok {
			if err := check(ghost, location); err != nil {
				return "", nil, err
			}
			b.WriteString(real)
			events = append(events, RewriteEvent{Location: location, GhostToken: ghost})
		} else {
			// Unknown ghost token — pass through unchanged.
			b.WriteString(ghost)
		}
		remaining = remaining[loc[1]:]
	}

	if len(events) == 0 {
		return s, nil, nil // no alloc if nothing changed
	}
	return b.String(), events, nil
}

// rewriteBody reads a request body, optionally decompresses it, rewrites ghost tokens,
// and returns a new *bytes.Reader along with the new byte length.
//
// If the body exceeds maxBodyInspectSize, it is passed through without inspection
// to avoid unbounded memory use.
//
// Gzip-encoded bodies are decompressed before scanning and recompressed afterward
// if any token is found.
func rewriteBody(body io.ReadCloser, encoding string, v vault.Vault, check func(ghost, loc string) error) ([]RewriteEvent, *bytes.Reader, int, error) {
	defer func() { _ = body.Close() }()

	// Read up to maxBodyInspectSize+1 bytes to detect oversized bodies.
	limited := io.LimitReader(body, maxBodyInspectSize+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("intercept: read body: %w", err)
	}

	// Too large — skip inspection, return as-is.
	if len(raw) > maxBodyInspectSize {
		return nil, bytes.NewReader(raw), len(raw), nil
	}

	isGzip := strings.EqualFold(encoding, "gzip")

	var content []byte
	if isGzip {
		gr, gzErr := gzip.NewReader(bytes.NewReader(raw))
		if gzErr != nil {
			// Cannot decompress — pass through without inspection.
			return nil, bytes.NewReader(raw), len(raw), nil
		}
		content, err = io.ReadAll(gr)
		_ = gr.Close()
		if err != nil {
			return nil, bytes.NewReader(raw), len(raw), nil
		}
	} else {
		content = raw
	}

	rewritten, evts, err := rewriteString(string(content), v, "body", check)
	if err != nil {
		return nil, nil, 0, err
	}
	if len(evts) == 0 {
		return nil, bytes.NewReader(raw), len(raw), nil
	}

	var out []byte
	if isGzip {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, gzErr := gw.Write([]byte(rewritten)); gzErr != nil {
			return nil, nil, 0, fmt.Errorf("intercept: recompress body: %w", gzErr)
		}
		if gzErr := gw.Close(); gzErr != nil {
			return nil, nil, 0, fmt.Errorf("intercept: recompress body: %w", gzErr)
		}
		out = buf.Bytes()
	} else {
		out = []byte(rewritten)
	}

	return evts, bytes.NewReader(out), len(out), nil
}

// isHopByHopHeader returns true for headers that must not be forwarded upstream.
func isHopByHopHeader(hdr string) bool {
	switch strings.ToLower(hdr) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailers", "transfer-encoding", "upgrade":
		return true
	}
	return false
}
