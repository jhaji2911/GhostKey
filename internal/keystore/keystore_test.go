package keystore

import (
	"os"
	"runtime"
	"testing"
)

func TestQuoteEscapes(t *testing.T) {
	if got := quote(`a"b\c`); got != `"a\"b\\c"` {
		t.Fatalf("got %s", got)
	}
}

func TestRejectsBadNamesAndSecrets(t *testing.T) {
	m := Memory{}
	if m.Set("GHOST::x", "line\nbreak") == nil {
		t.Error("a secret with a line break must be refused")
	}
	if checkName("GHOST::ok-1") != nil || checkName("x; rm -rf /") == nil {
		t.Error("name validation is wrong")
	}
}

// TestMacKeychainRoundTrip touches the real login keychain, so it only runs when asked.
func TestMacKeychainRoundTrip(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("GHOSTKEY_KEYCHAIN_TEST") == "" {
		t.Skip("set GHOSTKEY_KEYCHAIN_TEST=1 on macOS to run")
	}
	k := macKeychain{}
	g := "GHOST::ghostkey-selftest"   //nolint:gosec // a test item name, not a credential
	secret := `s3cr"et \ with spaces` //nolint:gosec // test value with quotes and a backslash
	if err := k.Set(g, secret); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Delete(g) }()
	got, err := k.Get(g)
	if err != nil || got != secret {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := k.Delete(g); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(g); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}
