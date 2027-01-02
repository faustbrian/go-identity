package oauthhttp_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
)

// w3cRequireError pins one exact refusal: status and JSON error code.
func w3cRequireError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != code {
		t.Fatalf("refusal = %d %q, want %d %q", w.Code, w.Body.String(), status, code)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
		t.Fatal("refusal carried browser custody")
	}
}

// w3cMiddleware binds one reference middleware at phase to h.
func w3cMiddleware(t *testing.T, h http.Handler, phase identityhttp.MiddlewarePhase, handler func(http.Handler) http.Handler) http.Handler {
	t.Helper()
	bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "w3c", Phase: phase, Order: 1, Handler: handler}}})
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// w3cReaderFromRecorder is a recorder whose writer also offers io.ReaderFrom,
// as net/http's own response writer does.
type w3cReaderFromRecorder struct{ *httptest.ResponseRecorder }

func (w w3cReaderFromRecorder) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(w.ResponseRecorder, r)
}

// w3cFailingWriter records headers but loses every body write.
type w3cFailingWriter struct {
	header http.Header
	status int
	writes int
}

func (w *w3cFailingWriter) Header() http.Header    { return w.header }
func (w *w3cFailingWriter) WriteHeader(status int) { w.status = status }
func (w *w3cFailingWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, io.ErrClosedPipe
}

type w3cErrReader struct{}

func (w3cErrReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type w3cClock struct{ now time.Time }

func (c w3cClock) Now() time.Time { return c.now }

// w3cOneTapFailure obtains a genuine native One Tap error of kind from the
// generic assertion validator, without provider I/O.
func w3cOneTapFailure(t *testing.T, kind onetap.ErrorKind) error {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "configured", Version: 1, Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/v1/oauth/callback", ClientID: "client", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	validator, err := onetap.NewAssertionValidator(onetap.AssertionConfig{Provider: provider, TenantID: "tenant", Origin: "https://app.example", PolicyID: "policy", PolicyVersion: 1, Clock: w3cClock{time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	callback := onetap.AssertionCallback{Origin: "https://foreign.example"}
	switch kind {
	case onetap.Unavailable:
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		ctx = cancelled
	case onetap.Denied:
	case onetap.InvalidInput:
		validator = nil
	case onetap.InvalidProof:
		t.Fatal("no offline source for kind", kind)
	}
	_, err = validator.Validate(ctx, onetap.ProviderBoundAdapterBinding{}, callback)
	var native *onetap.Error
	if !errors.As(err, &native) || native.Kind() != kind {
		t.Fatal("could not obtain a One Tap error of kind", kind, err)
	}
	return err
}
