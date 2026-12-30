package sessionhttp

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// A decoded issuance without its delivery holder is refused: there would be
// nowhere to deliver the bearer it issues.
func TestBearerIssueDecodeRefusesWithoutItsDelivery(t *testing.T) {
	config := identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 8192, MaximumDecodedBytes: 8192, MaximumFields: 32, MaximumDepth: 4},
		MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}},
	}
	network, err := identityhttp.NewNetworkResolver(config)
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := identityhttp.NewRequestDecoder(config.Limits)
	if err != nil {
		t.Fatal(err)
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{"https://app.example"}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, bearerIssuePath, strings.NewReader(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	if _, err := decodeBearerIssue(r, "https://app.example", network, decoder, origins); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatalf("err=%v", err)
	}
}
