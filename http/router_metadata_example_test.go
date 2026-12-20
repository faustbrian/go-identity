package identityhttp_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// This local example exercises the documented bounded outage profile. A
// deployment supplies its durable rate backend and shares the limiter with
// its other safe routes, rather than constructing one limiter per endpoint.
type metadataExampleUnavailableBackend struct{}

func (metadataExampleUnavailableBackend) Name() string { return "example-unavailable" }
func (metadataExampleUnavailableBackend) Admit(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}
func (metadataExampleUnavailableBackend) AdmitStrict(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, ratelimit.ErrUnavailable
}

func ExampleTransportPolicy_publicMetadata() {
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: metadataExampleUnavailableBackend{}, Namespace: "public-metadata", Now: time.Now,
		MaximumDuration: time.Second, EmergencyMaximumKeys: 32,
		Degraded: func(_ context.Context, event identityhttp.SafeRateEvent) error {
			fmt.Println("degraded:", event.OperationID, event.Allowed)
			return nil
		},
	})
	if err != nil {
		panic(err)
	}
	defer rate.Close()
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: identityhttp.NetworkConfig{PublicHosts: []string{"login.example"}, MaximumForwardedHops: 1,
			Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 4096,
				MaximumBodyBytes: 65536, MaximumDecodedBytes: 65536, MaximumFields: 128, MaximumDepth: 16}},
		HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"},
		PublicMetadata: rate,
	}, nil, nil)
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://login.example/openapi.json", nil)
	r.RequestURI, r.RemoteAddr = "/openapi.json", "192.0.2.1:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	fmt.Println(w.Code, bytes.Equal(w.Body.Bytes(), document.JSON()), len(document.Operations()))
	// Output:
	// degraded: identity.openapi.document true
	// 200 true 1
}
