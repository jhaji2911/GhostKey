package main

import (
	"bytes"
	"testing"

	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/proxy"
)

func constrainTestConfig(mappings map[string]string) *config.Config {
	cfg := &config.Config{}
	cfg.Vault.Backend = "file"
	cfg.Vault.Mappings = mappings
	cfg.Proxy.ListenAddr = "127.0.0.1:1" // nothing listens here
	return cfg
}

func TestConstrainCALimitsTheCAToBoundHosts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	caTrusted = func(string) bool { return false }
	t.Cleanup(func() { caTrusted = isCATrusted })

	ca, err := proxy.NewCAManager("", "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := ca.Constrained(); ok {
		t.Fatal("a fresh CA is already constrained")
	}

	cfg := constrainTestConfig(map[string]string{"GHOST::openai": testKey1})
	ca, err = constrainCA(cfg, ca)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := ca.Constrained(); !ok || !ca.Covers([]string{"api.openai.com"}) {
		t.Fatal("CA should be limited to api.openai.com")
	}
	if ca.Covers([]string{"bank.example.com"}) {
		t.Fatal("CA covers a host no key is bound to")
	}

	// Nothing new: the same CA is kept, so agents' trust stays valid.
	same, err := constrainCA(cfg, ca)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(same.CACertPEM(), ca.CACertPEM()) {
		t.Fatal("CA was replaced although it already covered every host")
	}

	// A key for a new provider: the CA is remade to cover both.
	cfg = constrainTestConfig(map[string]string{"GHOST::openai": testKey1, "GHOST::anthropic": "sk-ant-test"})
	wider, err := constrainCA(cfg, ca)
	if err != nil {
		t.Fatal(err)
	}
	if !wider.Covers([]string{"api.openai.com", "api.anthropic.com"}) {
		t.Fatal("CA should cover the new provider's host")
	}
}

func TestConstrainCALeavesASystemTrustedCAAlone(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	caTrusted = func(string) bool { return true }
	t.Cleanup(func() { caTrusted = isCATrusted })

	ca, err := proxy.NewCAManager("", "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := constrainCA(constrainTestConfig(map[string]string{"GHOST::openai": testKey1}), ca)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := got.Constrained(); ok {
		t.Fatal("a CA in the system trust store was replaced")
	}
}
