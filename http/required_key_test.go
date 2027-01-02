package identityhttp_test

import (
	"errors"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRequiredIdempotencyKeyHasOneRefusalPath(t *testing.T) {
	d, _ := identityhttp.NewRequestDecoder(decoderLimits())
	r := httptest.NewRequestWithContext(t.Context(), "POST", "/send", nil)
	r.Header.Set("Idempotency-Key", "send-original")
	got, err := d.RequiredIdempotencyKey(r)
	want, _ := identity.NewIdempotencyKey([]byte("send-original"))
	gotDigest, gotErr := got.Digest([32]byte{1})
	wantDigest, _ := want.Digest([32]byte{1})
	if err != nil || gotErr != nil || gotDigest != wantDigest {
		t.Fatal("a present required key was not returned exactly", err)
	}
	for name, edit := range map[string]func(){
		"missing":   func() {},
		"empty":     func() { r.Header.Set("Idempotency-Key", "") },
		"duplicate": func() { r.Header.Add("Idempotency-Key", "a"); r.Header.Add("Idempotency-Key", "b") },
		"malformed": func() { r.Header.Set("Idempotency-Key", "bad key") },
	} {
		r = httptest.NewRequestWithContext(t.Context(), "POST", "/send", nil)
		edit()
		got, err := d.RequiredIdempotencyKey(r)
		var decode identityhttp.DecodeError
		if !errors.As(err, &decode) || got != (identity.IdempotencyKey{}) {
			t.Fatal("a refused required key returned custody or another error", name, err)
		}
	}
}
