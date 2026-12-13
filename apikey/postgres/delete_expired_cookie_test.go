package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/faustbrian/go-identity/session"
)

func expiryCookieRequestFixture(t *testing.T) DeleteExpiredCookieRequest {
	t.Helper()
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("expiry-cookie-request"))
	if err != nil {
		t.Fatal(err)
	}
	return DeleteExpiredCookieRequest{TenantID: "tenant-a", Credential: credential, CSRF: csrf, IdempotencyKey: key, Limit: 1}
}

func TestDeleteExpiredCookieRequestKeepsTransportAndPageBounds(t *testing.T) {
	r := expiryCookieRequestFixture(t)
	if err := r.Validate(); err != nil {
		t.Fatal("explicit cookie request unavailable", err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*DeleteExpiredCookieRequest){
		func(r *DeleteExpiredCookieRequest) { r.Credential = bearer },
		func(r *DeleteExpiredCookieRequest) { r.Credential = session.Credential{} },
		func(r *DeleteExpiredCookieRequest) { r.CSRF = session.CSRFToken{} },
		func(r *DeleteExpiredCookieRequest) { r.TenantID = "" },
		func(r *DeleteExpiredCookieRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		func(r *DeleteExpiredCookieRequest) { r.Limit = 0 },
		func(r *DeleteExpiredCookieRequest) { r.Limit = 501 },
		func(r *DeleteExpiredCookieRequest) { r.Cursor = strings.Repeat("x", 513) },
		func(r *DeleteExpiredCookieRequest) { r.CorrelationID = strings.Repeat("x", 129) },
	} {
		bad := r
		mutate(&bad)
		if !errors.Is(bad.Validate(), apikey.ErrInvalid) {
			t.Fatal("invalid cookie/page shape accepted")
		}
	}
	for _, limit := range []uint16{1, 500} {
		r.Limit, r.Cursor = limit, strings.Repeat("x", 512)
		if err := r.Validate(); err != nil {
			t.Fatal("supported page bound rejected", err)
		}
	}
}

func TestDeleteExpiredCookieEntryNeverInvokesQuotaWithoutNativeCustody(t *testing.T) {
	r := expiryCookieRequestFixture(t)
	for _, service := range []*DeleteExpiredCookieService{nil, {}} {
		called := false
		out, err := service.DeleteExpiredWithAdmission(context.Background(), r, func(context.Context, identity.UserID) error {
			called = true
			return nil
		})
		if !errors.Is(err, apikey.ErrInvalid) || called || out.Receipt.Binding.CommandID != "" || out.Deleted != 0 || out.NextCursor != "" {
			t.Fatal("absent native custody admitted quota or fabricated a batch")
		}
	}
	if _, err := NewDeleteExpiredCookieService(nil, DeleteExpiredCookieConfig{}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("absent owners were configured")
	}
}

func TestDeleteExpiredCookieRequestNeverSerializesCredentials(t *testing.T) {
	r := expiryCookieRequestFixture(t)
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("cookie request serialization succeeded")
	}
	if wire, err := r.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("cookie request text serialization succeeded")
	}
	if got := fmt.Sprintf("%+v", r); got != "postgres.DeleteExpiredCookieRequest(redacted)" {
		t.Fatal("cookie request formatting exposed custody")
	}
}
