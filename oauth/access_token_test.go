package oauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-identity/oauth"
)

type accessClock struct{ nanos atomic.Int64 }

func (c *accessClock) Now() time.Time { return time.Unix(0, c.nanos.Load()).UTC() }

func newAccessClock() *accessClock {
	c := &accessClock{}
	c.nanos.Store(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func accessScopes(t *testing.T, scopes ...string) oauth.ScopeSet {
	t.Helper()
	value, err := oauth.NewScopeSet(scopes)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func accessResult(t *testing.T, c *accessClock) oauth.AccessTokenResult {
	t.Helper()
	result, err := oauth.NewAccessTokenResult([]byte("synthetic-access-value"), c.Now().Add(time.Minute), accessScopes(t, "profile", "email"), identity.CommitOutcomeCommitted, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(result.Destroy)
	return result
}

func TestAccessTokenRequestExplicitStoredOnlyCanonicalScopes(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("access-request-test"))
	if err != nil {
		t.Fatal(err)
	}
	original := []string{"profile", "email"}
	scopes, err := oauth.NewScopeSet(original)
	if err != nil {
		t.Fatal(err)
	}
	original[0] = "changed"
	request := oauth.AccessTokenRequest{Account: identity.AccountID("account-1"), Scopes: scopes, Refresh: oauth.StoredAccessTokenOnly(), IdempotencyKey: key}
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	canonical := request.CanonicalScopes()
	if !slices.Equal(canonical, []string{"email", "profile"}) || !slices.Equal(scopes.Values(), []string{"profile", "email"}) {
		t.Fatal("scope canonicalization mutated the original selection")
	}
	canonical[0] = "changed"
	if request.CanonicalScopes()[0] != "email" {
		t.Fatal("canonical scope projection aliases request")
	}
	for name, change := range map[string]func(*oauth.AccessTokenRequest){
		"zero account":      func(r *oauth.AccessTokenRequest) { r.Account = "" },
		"oversized account": func(r *oauth.AccessTokenRequest) { r.Account = identity.AccountID(strings.Repeat("a", 129)) },
		"omitted scopes":    func(r *oauth.AccessTokenRequest) { r.Scopes = oauth.ScopeSet{} },
		"zero policy":       func(r *oauth.AccessTokenRequest) { r.Refresh = oauth.RefreshPolicy{} },
		"zero key":          func(r *oauth.AccessTokenRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := request
			change(&invalid)
			if !errors.Is(invalid.Validate(), oauth.AccessTokenInvalidRequestError{}) {
				t.Fatal("invalid request did not retain operation-specific classification")
			}
		})
	}
	request.Scopes = accessScopes(t)
	if err := request.Validate(); err != nil || request.CanonicalScopes() == nil {
		t.Fatal("explicit empty scope selection was confused with omission")
	}
	var zero oauth.AccessTokenRequest
	if zero.Validate() == nil || zero.CanonicalScopes() != nil {
		t.Fatal("zero request is valid")
	}
}

func TestAccessTokenScopeBoundsPreserveExactSelection(t *testing.T) {
	values := make([]string, 64)
	for i := range values {
		values[i] = fmt.Sprintf("scope-%02d", i) + strings.Repeat("a", 120)
	}
	scopes, err := oauth.NewScopeSet(values)
	if err != nil {
		t.Fatal("denied 64 exact 128-byte scopes", err)
	}
	c := newAccessClock()
	result, err := oauth.NewAccessTokenResult([]byte("test"), c.Now().Add(time.Minute), scopes, identity.CommitOutcomeCommitted, c)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Destroy()
	values[0] = "changed"
	if len(result.Scopes()) != 64 || result.Scopes()[0] == "changed" {
		t.Fatal("scope cardinality or source ownership lost")
	}
	for _, invalid := range [][]string{append(scopes.Values(), "extra"), {""}, {strings.Repeat("a", 129)}, {"email", "email"}, {"two scopes"}, {"quoted\""}, {"slash\\"}, {"control\n"}} {
		if _, err := oauth.NewScopeSet(invalid); err == nil {
			t.Fatal("invalid scope request accepted")
		}
	}
	empty, err := oauth.NewAccessTokenResult([]byte("test"), c.Now().Add(time.Minute), accessScopes(t), identity.CommitOutcomeCommitted, c)
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Destroy()
	if empty.Scopes() == nil || len(empty.Scopes()) != 0 {
		t.Fatal("explicit empty result scope authority was not preserved")
	}
}

func TestAccessTokenResultCopiesMetadataAndRetiresBorrow(t *testing.T) {
	c := newAccessClock()
	source := []byte("synthetic-access-value")
	expiry := c.Now().Add(time.Minute)
	result, err := oauth.NewAccessTokenResult(source, expiry, accessScopes(t, "profile", "email"), identity.CommitOutcomeCommitted, c)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Destroy()
	clear(source)
	if !result.ExpiresAt().Equal(expiry) || result.Completion() != identity.CommitOutcomeCommitted || !slices.Equal(result.Scopes(), []string{"email", "profile"}) {
		t.Fatal("original committed metadata was not preserved")
	}
	scopes := result.Scopes()
	scopes[0] = "changed"
	if result.Scopes()[0] != "email" {
		t.Fatal("mutable result metadata")
	}
	var retained oauth.AccessTokenBytes
	if err := result.Use(context.Background(), func(_ context.Context, token oauth.AccessTokenBytes) error {
		retained = token
		if string(token.Bytes()) != "synthetic-access-value" || cap(token.Bytes()) != len(token.Bytes()) {
			t.Fatal("access-only borrow lost exact bytes/capacity")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retained.Bytes(), make([]byte, len(retained.Bytes()))) {
		t.Fatal("borrowed bytes survived callback return")
	}
	alias := result
	result.Destroy()
	result.Destroy()
	if alias.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("destroyed alias invoked"); return nil }) == nil {
		t.Fatal("destroyed alias accepted")
	}
	if !alias.ExpiresAt().Equal(expiry) || alias.Scopes()[0] != "email" {
		t.Fatal("retirement changed immutable metadata")
	}
}

func TestAccessTokenResultExpiryIsExclusiveAndTerminal(t *testing.T) {
	c := newAccessClock()
	result := accessResult(t, c)
	original := c.Now()
	c.nanos.Store(result.ExpiresAt().Add(-time.Nanosecond).UnixNano())
	if err := result.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { return nil }); err != nil {
		t.Fatal("denied before original expiry", err)
	}
	c.nanos.Store(result.ExpiresAt().UnixNano())
	if result.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("expired result invoked"); return nil }) == nil {
		t.Fatal("accepted exact expiry")
	}
	c.nanos.Store(original.UnixNano())
	if result.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("expired result resurrected"); return nil }) == nil {
		t.Fatal("clock reversal resurrected retired result")
	}
}

func TestAccessTokenResultRejectsInvalidConstruction(t *testing.T) {
	c := newAccessClock()
	for _, value := range [][]byte{nil, {}, []byte("\n"), bytes.Repeat([]byte("a"), 32769)} {
		if result, err := oauth.NewAccessTokenResult(value, c.Now().Add(time.Minute), accessScopes(t), identity.CommitOutcomeCommitted, c); err == nil {
			result.Destroy()
			t.Fatal("accepted invalid access bytes")
		}
	}
	for _, completion := range []identity.CommitOutcome{identity.CommitOutcomeInvalid, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress, 255} {
		if _, err := oauth.NewAccessTokenResult([]byte("test"), c.Now().Add(time.Minute), accessScopes(t), completion, c); err == nil {
			t.Fatal("accepted noncommitted completion")
		}
	}
	for _, expiry := range []time.Time{{}, c.Now(), c.Now().Add(-time.Nanosecond), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := oauth.NewAccessTokenResult([]byte("test"), expiry, accessScopes(t), identity.CommitOutcomeCommitted, c); err == nil {
			t.Fatal("accepted absent or expired deadline")
		}
	}
	if _, err := oauth.NewAccessTokenResult([]byte("test"), c.Now().Add(time.Minute), oauth.ScopeSet{}, identity.CommitOutcomeCommitted, c); err == nil {
		t.Fatal("accepted omitted scopes")
	}
	if _, err := oauth.NewAccessTokenResult([]byte("test"), c.Now().Add(time.Minute), accessScopes(t), identity.CommitOutcomeCommitted, nil); err == nil {
		t.Fatal("selected ambient clock")
	}
	result, err := oauth.NewAccessTokenResult(bytes.Repeat([]byte("a"), 32768), c.Now().Add(time.Minute), accessScopes(t), identity.CommitOutcomeCommitted, c)
	if err != nil {
		t.Fatal("denied inclusive maximum", err)
	}
	result.Destroy()
	var zero oauth.AccessTokenResult
	if zero.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("zero invoked"); return nil }) == nil || !zero.ExpiresAt().IsZero() || zero.Scopes() != nil || zero.Completion() != identity.CommitOutcomeInvalid {
		t.Fatal("zero result did not fail closed")
	}
	zero.Destroy()
	var projection oauth.AccessTokenBytes
	if projection.Bytes() != nil {
		t.Fatal("zero projection contained bytes")
	}
}

func TestAccessTokenResultCallbacksAreBoundedAndRedacted(t *testing.T) {
	result := accessResult(t, newAccessClock())
	if result.Use(nil, func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("nil context invoked"); return nil }) == nil || result.Use(context.Background(), nil) == nil {
		t.Fatal("accepted nil context/callback")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(result.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("cancelled invoked"); return nil }), context.Canceled) {
		t.Fatal("lost cancellation classification")
	}
	var retained []byte
	if err := result.Use(context.Background(), func(ctx context.Context, token oauth.AccessTokenBytes) error {
		retained = token.Bytes()
		if result.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("reentrant invoked"); return nil }) == nil {
			t.Fatal("reentrant use accepted")
		}
		panic("synthetic-panic-value")
	}); err == nil || strings.Contains(fmt.Sprintf("%#v", err), "synthetic-panic-value") || !bytes.Equal(retained, make([]byte, len(retained))) {
		t.Fatal("panic did not clear/redact borrow")
	}
	sentinel := errors.New("synthetic-callback-value")
	err := result.Use(context.Background(), func(context.Context, oauth.AccessTokenBytes) error { return sentinel })
	if !errors.Is(err, sentinel) || strings.Contains(fmt.Sprintf("%#v", err), sentinel.Error()) {
		t.Fatal("callback error classification/redaction lost")
	}
}

func TestAccessTokenResultNestedDiagnosticsDoNotRevealBytes(t *testing.T) {
	result := accessResult(t, newAccessClock())
	inspect := func(value any) {
		t.Helper()
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			text := fmt.Sprintf(verb, value)
			if strings.Contains(text, "synthetic-access-value") || strings.Contains(text, "115 121 110 116") || strings.Contains(text, "73796e7468") {
				t.Fatal("diagnostics revealed access bytes")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("implicit JSON serialization allowed")
		}
	}
	inspect(result)
	if err := result.Use(context.Background(), func(_ context.Context, token oauth.AccessTokenBytes) error {
		inspect(token)
		// Unexported nesting bypasses fmt.Formatter; the representation must
		// still keep secret bytes unreachable to recursive formatting.
		for _, value := range []any{struct{ token oauth.AccessTokenBytes }{token}, struct{ result oauth.AccessTokenResult }{result}} {
			for _, verb := range []string{"%v", "%+v", "%#v"} {
				text := fmt.Sprintf(verb, value)
				if strings.Contains(text, "synthetic-access-value") || strings.Contains(text, "115 121 110 116") || strings.Contains(text, "0x73, 0x79, 0x6e") {
					t.Fatal("nested diagnostics revealed access bytes")
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAccessTokenResultRequiresExplicitStringWireProjection(t *testing.T) {
	result := accessResult(t, newAccessClock())
	if err := result.Use(context.Background(), func(_ context.Context, token oauth.AccessTokenBytes) error {
		wire, err := json.Marshal(struct {
			AccessToken string `json:"access_token"`
		}{AccessToken: string(token.Bytes())})
		if err != nil {
			return err
		}
		if string(wire) != `{"access_token":"synthetic-access-value"}` {
			t.Fatal("explicit string wire projection changed token bytes")
		}
		if _, err := token.MarshalText(); err == nil {
			t.Fatal("implicit text projection allowed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := result.MarshalText(); err == nil {
		t.Fatal("implicit result text export allowed")
	}
	var request oauth.AccessTokenRequest
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("implicit request JSON export allowed")
	}
	if _, err := request.MarshalText(); err == nil {
		t.Fatal("implicit request text export allowed")
	}
}

func TestAccessTokenResultConcurrentUseAndDestroy(t *testing.T) {
	result := accessResult(t, newAccessClock())
	alias := result
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	var retained []byte
	go func() {
		done <- result.Use(ctx, func(ctx context.Context, token oauth.AccessTokenBytes) error {
			retained = token.Bytes()
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("borrow did not begin")
	}
	if alias.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("concurrent use invoked"); return nil }) == nil {
		t.Error("concurrent borrow accepted")
	}
	alias.Destroy()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retained, make([]byte, len(retained))) {
		t.Fatal("concurrent destruction did not retire borrow")
	}
	if result.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error { t.Fatal("retired use invoked"); return nil }) == nil {
		t.Fatal("alias retirement lost")
	}
}

func TestAccessTokenResultRefusesExpiryOutsideUTCYears(t *testing.T) {
	c := newAccessClock()
	west := time.FixedZone("west", -5*3600)
	inside := time.Date(9999, 12, 31, 18, 0, 0, 0, west)
	result, err := oauth.NewAccessTokenResult([]byte("test"), inside, accessScopes(t), identity.CommitOutcomeCommitted, c)
	if err != nil || !result.ExpiresAt().Equal(inside) || result.ExpiresAt().Location() != time.UTC {
		t.Fatalf("refused an expiry inside UTC year 9999: %v", err)
	}
	result.Destroy()
	straddle := time.Date(9999, 12, 31, 23, 0, 0, 0, west)
	if straddle.Year() != 9999 || straddle.UTC().Year() != 10000 {
		t.Fatal("fixture does not straddle the UTC year")
	}
	_, err = oauth.NewAccessTokenResult([]byte("test"), straddle, accessScopes(t), identity.CommitOutcomeCommitted, c)
	var invalid oauth.AccessTokenInvalidRequestError
	if !errors.As(err, &invalid) {
		t.Fatalf("admitted an expiry that encodes as UTC year 10000: %v", err)
	}
}
