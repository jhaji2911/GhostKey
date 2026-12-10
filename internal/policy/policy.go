// Package policy decides where each ghost token may be redeemed.
//
// A ghost token is only swapped for its real credential when the request goes to a
// host the token is bound to, in a part of the request the token is allowed to
// appear in, over HTTPS. Anything else is refused. Without this, a prompt-injected
// agent could send GHOST::openai-prod to an attacker's server and the proxy would
// hand over the real key.
//
// Policies come from two places, in priority order:
//  1. Explicit entries (the "policies" block in secrets.yaml, or "tokens" in ghostkey.yaml).
//  2. Built-in presets for well-known providers, chosen by the token's name
//     (GHOST::openai-prod uses the "openai" preset).
//
// A token with neither is never injected anywhere. GhostKey fails closed.
package policy

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// Where a token may appear in a request.
const (
	InHeader = "header"
	InQuery  = "query"
	InBody   = "body"
	InPath   = "path"
)

// Policy binds a ghost token to the hosts it may be sent to.
type Policy struct {
	// Hosts the real credential may be sent to. Exact names ("api.openai.com") or a
	// leading wildcard for subdomains ("*.example.com", which does not match example.com).
	Hosts []string `yaml:"hosts" mapstructure:"hosts" json:"hosts"`
	// In lists the parts of a request the token may appear in: header, query, body, path.
	// Empty means header only, which is where almost every API expects a key.
	In []string `yaml:"in,omitempty" mapstructure:"in" json:"in,omitempty"`
	// AllowHTTP permits injection over plain HTTP. Off by default: a real key sent in
	// cleartext is readable by anyone on the network path.
	AllowHTTP bool `yaml:"allow_http,omitempty" mapstructure:"allow_http" json:"allow_http,omitempty"`
}

// Entry is one ghost token's policy in list form, used in ghostkey.yaml where keys
// can't hold case-sensitive token names.
type Entry struct {
	Ghost  string `yaml:"ghost" mapstructure:"ghost"`
	Policy `yaml:",inline" mapstructure:",squash"`
}

// Source says where a resolved policy came from.
type Source string

const (
	SourceExplicit Source = "explicit"
	SourcePreset   Source = "preset"
	SourceNone     Source = "none"
)

// Presets are the default bindings for well-known providers, keyed by the first
// segment of the token name (GHOST::openai-prod → "openai").
var Presets = map[string]Policy{
	"openai":      {Hosts: []string{"api.openai.com"}},
	"anthropic":   {Hosts: []string{"api.anthropic.com"}},
	"github":      {Hosts: []string{"api.github.com", "uploads.github.com", "github.com"}},
	"huggingface": {Hosts: []string{"huggingface.co", "router.huggingface.co", "api-inference.huggingface.co"}},
	"hf":          {Hosts: []string{"huggingface.co", "router.huggingface.co", "api-inference.huggingface.co"}},
	"stripe":      {Hosts: []string{"api.stripe.com"}},
	"gemini":      {Hosts: []string{"generativelanguage.googleapis.com"}, In: []string{InHeader, InQuery}},
	"groq":        {Hosts: []string{"api.groq.com"}},
	"mistral":     {Hosts: []string{"api.mistral.ai"}},
	"deepseek":    {Hosts: []string{"api.deepseek.com"}},
	"openrouter":  {Hosts: []string{"openrouter.ai"}},
	"together":    {Hosts: []string{"api.together.xyz"}},
	"cohere":      {Hosts: []string{"api.cohere.com", "api.cohere.ai"}},
	"perplexity":  {Hosts: []string{"api.perplexity.ai"}},
	"xai":         {Hosts: []string{"api.x.ai"}},
	"fireworks":   {Hosts: []string{"api.fireworks.ai"}},
	"replicate":   {Hosts: []string{"api.replicate.com"}},
	"elevenlabs":  {Hosts: []string{"api.elevenlabs.io"}},
}

// Provider returns the preset key for a ghost token: the first segment of its name.
func Provider(ghost string) string {
	name := strings.ToLower(strings.TrimPrefix(ghost, "GHOST::"))
	if i := strings.IndexAny(name, "-_"); i > 0 {
		name = name[:i]
	}
	return name
}

// Resolve returns the policy for ghost: an explicit one if present, otherwise the
// provider preset, otherwise nothing.
func Resolve(ghost string, explicit map[string]Policy) (Policy, Source) {
	if p, ok := explicit[ghost]; ok && len(p.Hosts) > 0 {
		return p.normalized(), SourceExplicit
	}
	if p, ok := Presets[Provider(ghost)]; ok {
		return p.normalized(), SourcePreset
	}
	return Policy{}, SourceNone
}

func (p Policy) normalized() Policy {
	out := Policy{AllowHTTP: p.AllowHTTP}
	for _, h := range p.Hosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out.Hosts = append(out.Hosts, h)
		}
	}
	for _, in := range p.In {
		out.In = append(out.In, strings.ToLower(strings.TrimSpace(in)))
	}
	if len(out.In) == 0 {
		out.In = []string{InHeader}
	}
	return out
}

// Validate reports a malformed policy.
func (p Policy) Validate() error {
	if len(p.Hosts) == 0 {
		return fmt.Errorf("policy: at least one host is required")
	}
	for _, h := range p.Hosts {
		if strings.Contains(h, "/") || strings.Contains(h, ":") || strings.Count(h, "*") > 1 || (strings.Contains(h, "*") && !strings.HasPrefix(h, "*.")) {
			return fmt.Errorf("policy: %q is not a host name (use api.example.com or *.example.com)", h)
		}
	}
	for _, in := range p.In {
		switch strings.ToLower(in) {
		case InHeader, InQuery, InBody, InPath:
		default:
			return fmt.Errorf("policy: %q is not a request part (use header, query, body or path)", in)
		}
	}
	return nil
}

// AllowsHost reports whether the credential may be sent to host (a port is ignored).
func (p Policy) AllowsHost(host string) bool {
	host = strings.ToLower(stripPort(host))
	for _, h := range p.Hosts {
		if h == host {
			return true
		}
		if strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]) && len(host) > len(h)-1 {
			return true
		}
	}
	return false
}

// AllowsLocation reports whether the token may appear at loc, using the location
// names the interceptor emits ("header:Authorization", "url:query:key", "body", "url:path").
func (p Policy) AllowsLocation(loc string) bool {
	part := LocationPart(loc)
	for _, in := range p.In {
		if in == part {
			return true
		}
	}
	return false
}

// LocationPart maps an interceptor location to a policy request part.
func LocationPart(loc string) string {
	switch {
	case strings.HasPrefix(loc, "header:"):
		return InHeader
	case strings.HasPrefix(loc, "url:query:"):
		return InQuery
	case loc == "url:path":
		return InPath
	default:
		return InBody
	}
}

// Hosts returns every host any of the given ghosts may reach, sorted and de-duplicated.
// The proxy only intercepts TLS for these hosts; everything else is tunneled untouched.
func Hosts(ghosts []string, explicit map[string]Policy) []string {
	seen := map[string]bool{}
	for _, g := range ghosts {
		p, src := Resolve(g, explicit)
		if src == SourceNone {
			continue
		}
		for _, h := range p.Hosts {
			seen[h] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// MatchesAny reports whether host matches any pattern in hosts.
func MatchesAny(host string, hosts []string) bool {
	return Policy{Hosts: hosts}.AllowsHost(host)
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}
