package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPlatformBootstrapRequestRedactsTheCapability(t *testing.T) {
	r := PlatformBootstrapRequest{Capability: []byte("very-secret-capability"), Administrator: "root"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, r); got != "postgres.PlatformBootstrapRequest(redacted)" || strings.Contains(got, "secret") {
			t.Fatal("format exposed the capability", got)
		}
	}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("capability serialized as JSON")
	}
	if _, err := r.MarshalText(); err == nil {
		t.Fatal("capability serialized as text")
	}
}
