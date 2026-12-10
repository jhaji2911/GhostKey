package policy

import "testing"

func TestValidate(t *testing.T) {
	good := []Policy{{Hosts: []string{"api.openai.com"}}, {Hosts: []string{"*.example.com"}, In: []string{"header", "query"}}}
	bad := []Policy{{}, {Hosts: []string{"https://api.openai.com"}}, {Hosts: []string{"api.openai.com:443"}},
		{Hosts: []string{"api.*.com"}}, {Hosts: []string{"x.com"}, In: []string{"cookie"}}}
	for _, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for _, p := range bad {
		if p.Validate() == nil {
			t.Errorf("%+v should be invalid", p)
		}
	}
}

func TestResolvePrefersExplicit(t *testing.T) {
	explicit := map[string]Policy{"GHOST::openai-proxy": {Hosts: []string{"llm.internal.example.com"}}}
	p, src := Resolve("GHOST::openai-proxy", explicit)
	if src != SourceExplicit || !p.AllowsHost("llm.internal.example.com") || p.AllowsHost("api.openai.com") {
		t.Fatalf("got %+v from %s", p, src)
	}
	if _, src := Resolve("GHOST::openai-prod", nil); src != SourcePreset {
		t.Fatalf("preset not used: %s", src)
	}
	if _, src := Resolve("GHOST::mystery", nil); src != SourceNone {
		t.Fatalf("unknown provider should resolve to none: %s", src)
	}
}
