//go:build integration

package reference_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type compatibilityConsumerClock struct{ now time.Time }

func (c *compatibilityConsumerClock) Now() time.Time { return c.now }

func compatibilityConsumerKey(t *testing.T, id string) (session.StatelessSessionKey, ed25519.PrivateKey) {
	t.Helper()
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate dedicated compatibility signing key", err)
	}
	key := session.StatelessSessionKey{ID: id, VerificationKey: public}
	if _, err := rand.Read(key.WrappingKey[:]); err != nil {
		t.Fatal("generate independent compatibility wrapping key", err)
	}
	return key, signer
}

// Reuse genuine signup, verification and password signin, not seeded session
// rows or an observation callback. The consumer only calls exported APIs.
func TestReferencePostgresStatelessCompatibilityConsumer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	f := newReferenceAPIKeyAccountBlockFixture(t, ctx)
	human := registerReferenceOrganizationHuman(t, ctx, f.client, f.origin, f.origin, f.features, f.workers, f.messages, "stateless-compatibility-reader")
	token, err := session.ParseToken(human.cookies[0].Value)
	if err != nil {
		t.Fatal("parse original password browser possession", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("retain original password cookie custody", err)
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	primary, err := f.features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := primary.Get(ctx, request)
	if err != nil || admitted.ValidateAt(time.Now()) != nil {
		t.Fatal("original password session lacks current primary admission", err)
	}
	spec, err := admitted.Session.Bindings()
	if err != nil || spec.UserID != human.user {
		t.Fatal("primary admission lost genuine registered subject", err)
	}
	wantScope := session.StatelessSessionScope{TenantID: spec.TenantID, UserID: spec.UserID, FamilyID: spec.FamilyID, SessionID: spec.SessionID}
	lifetime, err := admitted.Session.Lifetime(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-compatibility-read", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldSigner := compatibilityConsumerKey(t, "compatibility-old")
	newKey, newSigner := compatibilityConsumerKey(t, "compatibility-new")
	selection := session.StatelessSessionConfig{
		Use: session.StatelessCompatibilityRead, Issuer: "independent-consumer", Environment: "local-test",
		Cookie: policy, MaximumAge: 15 * time.Minute, MaximumCookieBytes: 3800,
		Keys: []session.StatelessSessionKey{oldKey}, SigningKeyID: oldKey.ID, SigningKey: oldSigner,
	}
	trace := &referenceSessionCacheProof{}
	deps := f.deps
	deps.PostgreSQL = trace.tracePrimary(t, ctx, f.live.pool)
	selected := f.config
	native := *selected.Session
	selected.Session = &native
	selected.Session.Stateless = &selection
	stores, features := composeReferenceAPIKeyGraph(t, selected, deps, []deliverypg.WorkerConfig{f.worker})
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize compatibility-selected graph over genuine retained history", err)
	}
	issuer, err := features.StatelessSessions()
	if err != nil {
		t.Fatal("explicit compatibility selection did not expose native issuer", err)
	}
	issue := func(owner reference.StatelessSessionIssuer) *http.Cookie {
		t.Helper()
		before := trace.reads.Load()
		out, err := owner.IssueCookie(ctx, request)
		if err != nil || trace.reads.Load() <= before {
			t.Fatal("compatibility issuance did not freshly read native primary", err)
		}
		header, err := out.HeaderValue()
		if err != nil {
			t.Fatal("explicit cookie delivery unavailable", err)
		}
		cookie, err := http.ParseSetCookie(header)
		if err != nil || cookie.Value == "" || cookie.Name != "__Host-compatibility-read" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("original browser-only choice or dedicated cookie policy was lost")
		}
		return cookie
	}
	issuedBefore := time.Now()
	oldCookie := issue(issuer)
	issuedAfter := time.Now()
	localClock := &compatibilityConsumerClock{now: issuedAfter}
	verifier := func(keys ...session.StatelessSessionKey) *session.StatelessSessionCodec {
		t.Helper()
		// Deliberately construct from scratch: no source, signer or signing ID.
		out, err := session.NewStatelessSessionCodec(session.StatelessSessionConfig{
			Use: session.StatelessCompatibilityRead, Issuer: selection.Issuer, Environment: selection.Environment,
			Audience: spec.Audience, Clock: localClock, Cookie: policy,
			MaximumAge: selection.MaximumAge, MaximumCookieBytes: selection.MaximumCookieBytes, Keys: keys,
		})
		if err != nil {
			t.Fatal("independent verifier requires neither source nor signer", err)
		}
		return out
	}
	lookup := func(scope session.StatelessSessionScope) session.AuthoritySnapshot {
		if scope != wantScope {
			t.Fatal("local snapshot lookup was not scoped to the authenticated session")
		}
		return spec.Authority
	}
	oldVerifier := verifier(oldKey)
	reads := trace.reads.Load()
	first, err := oldVerifier.Verify(ctx, otpTenant, []string{oldCookie.Value}, lookup)
	if err != nil || first.Scope != wantScope || first.Version != spec.Version || first.FamilyVersion != spec.FamilyVersion || first.Remember != spec.Remember.Choice() || first.Authentication != spec.Authentication.Kind || !first.AuthenticatedAt.Equal(spec.Authentication.Proof.IssuedAt) || !first.SessionStart.Equal(spec.IssuedAt) || first.ExpiresAt.After(lifetime.ExpiresAt) || first.ExpiresAt.After(issuedAfter.Add(selection.MaximumAge)) {
		t.Fatal("independent read changed original identity, authentication or expiry", err)
	}
	wantEarliestExpiry := issuedBefore.Add(selection.MaximumAge)
	if lifetime.ExpiresAt.Before(wantEarliestExpiry) {
		wantEarliestExpiry = lifetime.ExpiresAt
	}
	if first.ExpiresAt.Before(wantEarliestExpiry) {
		t.Fatal("native offline expiry did not retain the selected original lifetime")
	}
	localClock.now = first.ExpiresAt.Add(-time.Second)
	later, err := oldVerifier.Verify(ctx, otpTenant, []string{oldCookie.Value}, lookup)
	if err != nil || !later.ExpiresAt.Equal(first.ExpiresAt) || trace.reads.Load() != reads {
		t.Fatal("offline read renewed expiry or consulted primary", err)
	}
	localClock.now = issuedAfter
	if _, err := oldVerifier.IssueCookie(ctx, request); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("source-free verifier unexpectedly issued a credential", err)
	}
	missing := func(session.StatelessSessionScope) session.AuthoritySnapshot { return session.AuthoritySnapshot{} }
	if _, err := oldVerifier.Verify(ctx, otpTenant, []string{oldCookie.Value}, missing); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("unselected local scope was accepted", err)
	}

	rotatedSelection := selection
	rotatedSelection.Keys = []session.StatelessSessionKey{oldKey, newKey}
	rotatedSelection.SigningKeyID, rotatedSelection.SigningKey = newKey.ID, newSigner
	rotatedConfig := selected
	rotatedNative := *selected.Session
	rotatedConfig.Session = &rotatedNative
	rotatedConfig.Session.Stateless = &rotatedSelection
	_, rotatedFeatures := composeReferenceAPIKeyGraph(t, rotatedConfig, deps, []deliverypg.WorkerConfig{f.worker})
	if err := rotatedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	rotatedIssuer, err := rotatedFeatures.StatelessSessions()
	if err != nil {
		t.Fatal(err)
	}
	newCookie := issue(rotatedIssuer)
	localClock.now = time.Now()
	overlap, retired := verifier(oldKey, newKey), verifier(newKey)
	for _, cookie := range []*http.Cookie{oldCookie, newCookie} {
		if _, err := overlap.Verify(ctx, otpTenant, []string{cookie.Value}, lookup); err != nil {
			t.Fatal("independent overlap verifier rejected an intended key", err)
		}
	}
	if _, err := oldVerifier.Verify(ctx, otpTenant, []string{newCookie.Value}, lookup); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("new issuance did not select the new signing key", err)
	}
	if _, err := retired.Verify(ctx, otpTenant, []string{oldCookie.Value}, lookup); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("retired verification pair still admitted old cookie", err)
	}
	if _, err := retired.Verify(ctx, otpTenant, []string{newCookie.Value}, lookup); err != nil {
		t.Fatal("current verification pair rejected new cookie", err)
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.IssueCookie(ctx, request); err == nil {
		t.Fatal("retained compatibility issuer bypassed graph closure")
	}
	reads = trace.reads.Load()
	if _, err := oldVerifier.Verify(ctx, otpTenant, []string{oldCookie.Value}, lookup); err != nil || trace.reads.Load() != reads {
		t.Fatal("independent historical read depended on issuer graph lifetime", err)
	}
	localClock.now = first.ExpiresAt
	if _, err := oldVerifier.Verify(ctx, otpTenant, []string{oldCookie.Value}, lookup); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("original exclusive offline expiry was renewed", err)
	}

	// Ordinary feature composition refuses stronger account-session selection.
	// Removing the incompatible feature restores the same explicit codec profile.
	conflict := selected
	httpSelection := *selected.HTTPSession
	conflict.HTTPSession = &httpSelection
	conflict.HTTPSession.AccountSessions = true
	bad, err := reference.ComposeStores(conflict, deps)
	if err == nil {
		_ = bad.Close(ctx)
		t.Fatal("account-session feature silently selected offline compatibility")
	}
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_session_stateless" {
		t.Fatal("incompatible feature did not fail at stateless selection", err)
	}
	conflict.HTTPSession.AccountSessions = false
	restored, err := reference.ComposeStores(conflict, deps)
	if err != nil {
		t.Fatal("removing incompatible feature failed to restore explicit selection", err)
	}
	if err := restored.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
