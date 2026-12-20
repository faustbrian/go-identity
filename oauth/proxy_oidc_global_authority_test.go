package oauth

import (
	"context"
	"testing"
)

func TestProxyOIDCEvidenceAuthenticatesProductionGlobalAuthority(t *testing.T) {
	codec, _, _, binding, identity := proxyOIDCEvidenceFixture(t)
	binding.ProductionGlobalAuthority, binding.ProductionGlobalVersion = "production-directory", 7
	wire, err := codec.Seal(context.Background(), binding, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := codec.Open(context.Background(), binding, wire); err != nil {
		t.Fatal("original production-global binding did not open", err)
	}
	for name, change := range map[string]func(*ProxyOIDCEvidenceBinding){
		"authority":         func(b *ProxyOIDCEvidenceBinding) { b.ProductionGlobalAuthority = "other-directory" },
		"epoch":             func(b *ProxyOIDCEvidenceBinding) { b.ProductionGlobalVersion++ },
		"legacy downgrade":  func(b *ProxyOIDCEvidenceBinding) { b.ProductionGlobalAuthority, b.ProductionGlobalVersion = "", 0 },
		"partial authority": func(b *ProxyOIDCEvidenceBinding) { b.ProductionGlobalVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			other := binding
			change(&other)
			if _, err := codec.Open(context.Background(), other, wire); err == nil {
				t.Fatal("changed production-global binding opened original evidence")
			}
		})
	}
}
