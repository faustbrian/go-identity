package otphttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// replayEmailOwner is an authenticated email verification owner with the
// committed-replay probe. It counts source lookups, probes and sends.
type replayEmailOwner struct {
	deniedEmailVerificationOwner
	t         *testing.T
	record    session.Session
	committed map[[32]byte]bool
	probeErr  error
	probes    int
	lookups   int
	sends     int
}

func (o *replayEmailOwner) EmailVerificationSession(context.Context, identity.TenantID, otp.SendFlow) (session.Session, error) {
	return o.record, nil
}

func (o *replayEmailOwner) EmailVerificationSendDestination(context.Context, otp.EmailVerificationSendRequest) (otp.DestinationInput, error) {
	o.lookups++
	return otp.NewDestinationInput("pending@example.test")
}

func (o *replayEmailOwner) SendEmailVerification(_ context.Context, r otp.EmailVerificationSendRequest) (otp.SendResult, error) {
	o.sends++
	command, _ := identity.NewCommandID()
	return otp.SendResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted}, nil
}

func (o *replayEmailOwner) KeyedEmailVerificationSendReplay(ctx context.Context, r otp.EmailVerificationSendRequest) (bool, error) {
	o.probes++
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil || r.UserID != "user-a" {
		o.t.Error("invalid or unbounded email verification replay probe")
	}
	if o.probeErr != nil {
		return true, o.probeErr
	}
	digest, err := r.IdempotencyKey.Digest([32]byte{1})
	if err != nil {
		return false, err
	}
	return o.committed[digest], nil
}

var _ otphttp.KeyedEmailVerificationSendReplayer = (*replayEmailOwner)(nil)

func TestEmailVerificationSendCommittedReplaySkipsOnlyTheDestinationBudget(t *testing.T) {
	base, _, device := sendFixture(t)
	now := base.Now()
	csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	digest, _ := token.Digest(lookup, "tenant-a")
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	proof := auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: now.Add(-time.Minute), LastActivityAt: now.Add(-time.Minute), Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}}
	csrf, _ := session.NewCSRFToken()
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	csrfWire, _ := csrf.Reveal()
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	owner := &replayEmailOwner{t: t, record: record, committed: map[[32]byte]bool{}}
	h, err := otphttp.NewEmailVerificationSendHandler(otphttp.EmailVerificationConfig{Network: base.Network, Service: owner, Source: owner, DeliveryRate: base.Rate, Cookie: cookie, Origin: base.Origin, CSRFKeys: []session.CSRFKey{csrfKey}, Device: base.Device, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	send := func(key string) int {
		t.Helper()
		r := device.Clone(t.Context())
		body := `{"flowID":"session-a","addressID":"address-a","addressVersion":1}`
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		r.Header.Del("Cookie")
		for _, c := range device.Cookies() {
			if c.Name == "__Host-identity_device" {
				r.AddCookie(c)
			}
		}
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		r.Header.Set("X-CSRF-Token", csrfWire)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 5 {
		if code := send("verify-" + string(rune('a'+i))); code != http.StatusAccepted {
			t.Fatal("email verification budget changed", i, code)
		}
	}
	// A false answer pays the spent destination bucket. IP: four left.
	sends, probes := owner.sends, owner.probes
	if code := send("verify-new"); code != http.StatusTooManyRequests || owner.sends != sends || owner.probes != probes+1 {
		t.Fatal("a new email verification send after the budget was not refused", code)
	}
	// A probe error is never a skip. IP: three left.
	owner.probeErr = errors.New("probe outage")
	if code := send("verify-a"); code != http.StatusTooManyRequests || owner.sends != sends {
		t.Fatal("an email verification probe error skipped the budget", code)
	}
	owner.probeErr = nil
	committed, _ := identity.NewIdempotencyKey([]byte("verify-a"))
	key, _ := committed.Digest([32]byte{1})
	owner.committed[key] = true
	for i := range 3 {
		if code := send("verify-a"); code != http.StatusAccepted || owner.sends != sends+i+1 {
			t.Fatal("a committed email verification replay was charged or not replayed", i, code)
		}
	}
	// The loop hits the IP limit, and an IP-refused request reaches neither
	// the source lookup, the probe nor Send.
	sends, probes, lookups := owner.sends, owner.probes, owner.lookups
	for i := range 2 {
		if code := send("verify-a"); code != http.StatusTooManyRequests {
			t.Fatal("a committed email verification replay loop escaped the IP limit", i, code)
		}
	}
	if owner.probes != probes || owner.sends != sends || owner.lookups != lookups {
		t.Fatal("an IP-refused email verification send did owner work")
	}
}
