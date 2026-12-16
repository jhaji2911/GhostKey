package scan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Options tune a file scan.
type Options struct {
	// MaxFileSize skips larger files. Zero means 1 MB.
	MaxFileSize int64
	// MaxFiles stops the scan after this many files. Zero means no limit.
	MaxFiles int
}

// IgnoreMarker on a line suppresses every finding on that line.
const IgnoreMarker = "ghostkey:ignore"

type credentialRule struct {
	kind   string
	re     *regexp.Regexp
	ghost  string // ghost token suffix; "" when GhostKey can't stand in for the key
	advice string // what to do instead, when ghost is ""
}

const rotateAdvice = "Move it out of this folder (a secrets manager, or your shell profile) and rotate it."

// Ordered so a more specific shape wins: an Anthropic key also looks like sk-….
// Every ghost suffix here has a host preset in the policy package.
var credentialRules = []credentialRule{
	{kind: "Anthropic API key", re: regexp.MustCompile(`\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}`), ghost: "anthropic"},
	{kind: "OpenAI API key", re: regexp.MustCompile(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}`), ghost: "openai"},
	{kind: "OpenAI API key", re: regexp.MustCompile(`\bsk-[A-Za-z0-9]{48}\b`), ghost: "openai"},
	{kind: "GitHub token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghr)_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{22,}`), ghost: "github"},
	{kind: "GitHub Actions token", re: regexp.MustCompile(`\bghs_[A-Za-z0-9]{36,}`), ghost: "github-actions"},
	{kind: "Stripe secret key", re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{24,}`), ghost: "stripe"},
	{kind: "Stripe test key", re: regexp.MustCompile(`\bsk_test_[0-9A-Za-z]{24,}`), ghost: "stripe-test"},
	{kind: "Hugging Face token", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}`), ghost: "huggingface"},
	// AWS SDKs sign each request with the secret locally, so it never crosses the
	// network for GhostKey to swap in.
	{kind: "AWS access key ID", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		advice: "GhostKey can't stand in for AWS keys: the SDK signs requests with them locally. Use short-lived credentials (aws sso login, IAM roles) and rotate this one."},
	// A Google API key may be for any Google API, so there's no safe host to bind it to.
	{kind: "Google API key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		advice: "GhostKey doesn't know which Google API this key is for. " + rotateAdvice},
	{kind: "Slack token", re: regexp.MustCompile(`\bxox[abposr]-[0-9A-Za-z-]{10,}`), advice: rotateAdvice},
}

// placeholderValue spots documentation examples such as AKIAIOSFODNN7EXAMPLE and
// made-up test keys such as sk-proj-abcdefghij….
var placeholderValue = regexp.MustCompile(`EXAMPLE|(?i:x{8,}|0{12,}|abcdefghij|0123456789)`)

// Identify reports whether v, on its own, is a credential GhostKey recognizes, and
// returns its kind and suggested ghost token suffix ("" if it can't be ghosted).
func Identify(v string) (kind, ghost string, ok bool) {
	for _, r := range credentialRules {
		if loc := r.re.FindStringIndex(v); loc != nil && loc[0] == 0 && loc[1] == len(v) && !placeholderValue.MatchString(v) {
			return r.kind, r.ghost, true
		}
	}
	return "", "", false
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".cache": true, "target": true, ".terraform": true,
}

var skipExts = map[string]bool{
	".lock": true, ".sum": true, ".bin": true, ".exe": true, ".wasm": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
	".zip": true, ".tar": true, ".gz": true, ".br": true, ".pdf": true,
}

// Files scans every text file under root.
func Files(root string, opt Options) (*Report, error) {
	if opt.MaxFileSize == 0 {
		opt.MaxFileSize = 1 << 20
	}
	r := &Report{Root: root}
	ghosts := newGhostNamer()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip what we can't read
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if opt.MaxFiles > 0 && r.Files >= opt.MaxFiles {
			r.Truncated = true
			return filepath.SkipAll
		}
		if !d.Type().IsRegular() || skipExts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > opt.MaxFileSize {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // a path from walking the directory being scanned
		if err != nil || bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
			return nil // unreadable or binary
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "." {
			rel = filepath.Base(path)
		}
		r.Files++
		r.Findings = append(r.Findings, scanText(rel, string(data), ghosts)...)
		return nil
	})
	r.Sort()
	return r, err
}

// scanText finds credentials and private keys in one file.
func scanText(rel, text string, ghosts *ghostNamer) []Finding {
	lines := strings.Split(text, "\n")
	out := privateKeys(rel, text, lines)
	for i, line := range lines {
		if strings.Contains(line, IgnoreMarker) {
			continue
		}
		var taken [][]int
		for _, r := range credentialRules {
			for _, loc := range r.re.FindAllStringIndex(line, -1) {
				if overlaps(taken, loc) {
					continue
				}
				taken = append(taken, loc)
				v := line[loc[0]:loc[1]]
				if placeholderValue.MatchString(v) {
					continue
				}
				f := Finding{Kind: r.kind, File: rel, Line: i + 1, Masked: Mask(v), Advice: r.advice, value: v}
				if r.ghost != "" {
					f.Ghost = ghosts.name(r.ghost, v)
				}
				out = append(out, f)
			}
		}
	}
	return out
}

func overlaps(taken [][]int, loc []int) bool {
	for _, t := range taken {
		if loc[0] < t[1] && t[0] < loc[1] {
			return true
		}
	}
	return false
}

var pemBegin = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----`)

// privateKeys reports private keys. GhostKey can't stand in for one, so the
// advice is to move it.
func privateKeys(rel, text string, lines []string) []Finding {
	var out []Finding
	for _, m := range pemBegin.FindAllStringSubmatchIndex(text, -1) {
		line := strings.Count(text[:m[0]], "\n") + 1
		if strings.Contains(lines[line-1], IgnoreMarker) {
			continue
		}
		alg := "unknown type"
		if block, _ := pem.Decode([]byte(text[m[0]:])); block != nil {
			alg = privateKeyAlg(block)
		}
		out = append(out, Finding{
			Kind: "Private key (" + alg + ")", File: rel, Line: line, Masked: text[m[2]:m[3]],
			Advice: "Move it out of this folder (a secrets manager, or a path the agent can't read) and rotate it if it was ever committed.",
		})
	}
	return out
}

func privateKeyAlg(b *pem.Block) string {
	switch b.Type {
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			return fmt.Sprintf("RSA-%d", k.N.BitLen())
		}
		return "RSA"
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			return "ECDSA " + k.Curve.Params().Name
		}
		return "EC"
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return "PKCS#8"
		}
		switch k := k.(type) {
		case *rsa.PrivateKey:
			return fmt.Sprintf("RSA-%d", k.N.BitLen())
		case *ecdsa.PrivateKey:
			return "ECDSA " + k.Curve.Params().Name
		case ed25519.PrivateKey:
			return "Ed25519"
		}
		return "PKCS#8"
	case "OPENSSH PRIVATE KEY":
		return "OpenSSH"
	case "ENCRYPTED PRIVATE KEY":
		return "encrypted"
	}
	return strings.TrimSuffix(b.Type, " PRIVATE KEY")
}

// ghostNamer gives each distinct secret its own ghost token: the same key found in
// two files shares one name, and a second, different OpenAI key gets
// GHOST::openai-2.
type ghostNamer struct {
	byValue map[string]string
	used    map[string]bool
}

func newGhostNamer() *ghostNamer {
	return &ghostNamer{byValue: map[string]string{}, used: map[string]bool{}}
}

func (g *ghostNamer) name(suffix, value string) string {
	if n, ok := g.byValue[value]; ok {
		return n
	}
	n := "GHOST::" + suffix
	for i := 2; g.used[n]; i++ {
		n = fmt.Sprintf("GHOST::%s-%d", suffix, i)
	}
	g.used[n] = true
	g.byValue[value] = n
	return n
}
