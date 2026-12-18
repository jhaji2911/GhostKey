package proxy

import (
	"crypto/x509"
	"testing"
)

func TestConstrainedCAOnlySignsForPermittedHosts(t *testing.T) {
	caCert, caKey, err := GenerateCA([]string{"api.openai.com", "*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	m := &CAManager{caCert: caCert, caKey: caKey}
	if ok, _ := m.Constrained(); !ok {
		t.Fatal("CA should report constraints")
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	for _, host := range []string{"api.openai.com", "a.example.com"} {
		leaf, err := m.CertForHost(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		parsed, _ := x509.ParseCertificate(leaf.Certificate[0])
		if _, err := parsed.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Errorf("%s should verify: %v", host, err)
		}
	}
	for _, host := range []string{"bank.example.org", "example.com.evil.net", "127.0.0.1"} {
		if _, err := m.CertForHost(host); err == nil {
			t.Errorf("constrained CA signed for %s", host)
		}
	}
	// Even a leaf forged with the stolen key is rejected by standard verification.
	forged, err := m.generateLeaf("bank.example.org")
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := x509.ParseCertificate(forged.Certificate[0])
	if _, err := parsed.Verify(x509.VerifyOptions{DNSName: "bank.example.org", Roots: pool}); err == nil {
		t.Fatal("a leaf outside the constraints verified")
	}
}

func TestCovers(t *testing.T) {
	caCert, caKey, err := GenerateCA([]string{"api.openai.com", "*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	m := &CAManager{caCert: caCert, caKey: caKey}
	for _, hosts := range [][]string{{"api.openai.com"}, {"*.example.com"}, {"api.openai.com", "a.example.com"}} {
		if !m.Covers(hosts) {
			t.Errorf("should cover %v", hosts)
		}
	}
	for _, hosts := range [][]string{{"api.anthropic.com"}, {"api.openai.com", "*.example.org"}} {
		if m.Covers(hosts) {
			t.Errorf("should not cover %v", hosts)
		}
	}
}
