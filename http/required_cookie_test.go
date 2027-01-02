package identityhttp_test

import (
	"errors"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRequiredCookieBearerHasOneRefusalPath(t *testing.T) {
	d, _ := identityhttp.NewRequestDecoder(decoderLimits())
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/verify", nil)
	r.Header.Set("Cookie", "__Host-flow=flow-original; other=safe")
	got, err := d.RequiredCookieBearer(r, "__Host-flow")
	if err != nil || got.Token() != "flow-original" {
		t.Fatal("a present required cookie was not returned exactly", err)
	}
	for name, edit := range map[string]func(){
		"missing":       func() { r.Header.Set("Cookie", "other=safe") },
		"no cookies":    func() { r.Header.Del("Cookie") },
		"duplicate":     func() { r.Header.Set("Cookie", "__Host-flow=a; __Host-flow=b") },
		"authorization": func() { r.Header.Set("Cookie", "__Host-flow=flow-original"); r.Header.Set("Authorization", "Bearer x") },
	} {
		r = httptest.NewRequestWithContext(t.Context(), "POST", "/verify", nil)
		edit()
		got, err := d.RequiredCookieBearer(r, "__Host-flow")
		var decode identityhttp.DecodeError
		if !errors.As(err, &decode) || got.Token() != "" {
			t.Fatal("a refused required cookie returned custody or another error", name, err)
		}
	}
	if got, err := d.RequiredCookieBearer(r, "bad name"); !errors.Is(err, identityhttp.ErrInvalidInput) || got.Token() != "" {
		t.Fatal("an invalid cookie name was not refused exactly", err)
	}
}
