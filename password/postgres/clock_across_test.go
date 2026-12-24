package passwordpostgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// Each case judges stamps written on one clock with a check reading the
// other: the judging clock trails the stamps (the stamping clock leads), or
// leads them, or the stamps lead it by more than identity.MaximumStampLead.
var acrossClockCases = []struct {
	name     string
	lead     time.Duration // how far the stamps lead the judging clock
	admitted bool
}{
	{"judging clock trails the stamps by 2s", 2 * time.Second, true},
	{"judging clock leads the stamps by 100ms", -100 * time.Millisecond, true},
	{"stamps beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
}

func TestEmailPrimaryCheckTimeJudgesProofAndSessionAcrossClocks(t *testing.T) {
	source, request, fields, _ := phonePrimaryFixture(t, phonePrimaryAction)
	admission, err := source.Restore(context.Background(), request, fields)
	if err != nil {
		t.Fatal(err)
	}
	state := admission.primary.custody()
	stamped := state.record.Proof.Proof.IssuedAt
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			err := state.checkTime(stamped.Add(-tc.lead))
			if tc.admitted && err != nil {
				t.Fatal("proof and session within the maximum lead were refused", err)
			}
			if !tc.admitted && err == nil {
				t.Fatal("proof beyond the maximum lead was admitted")
			}
		})
	}
	// Deadlines are still judged on the reading clock.
	if state.checkTime(state.record.Proof.Proof.ExpiresAt) == nil {
		t.Fatal("expired proof was admitted")
	}
}

func TestReauthenticationInstantBoundsEveryStampAgainstNow(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			original := clockSession(t, now.Add(tc.lead))
			at, err := reauthenticationInstant(now, now, original)
			if tc.admitted != (err == nil) {
				t.Fatal("session stamp lead decision", tc.lead, err)
			}
			if tc.admitted {
				if want := maxTime(now, now.Add(tc.lead)); !at.Equal(want) {
					t.Fatal("judging instant", at, want)
				}
				if _, err := original.Lifetime(at); err != nil {
					t.Fatal("session refused at the judging instant", err)
				}
			}
			// The proof is bounded against now, not against a session-led instant.
			if _, err := reauthenticationInstant(now, now.Add(tc.lead), clockSession(t, now)); tc.admitted != (err == nil) {
				t.Fatal("proof stamp lead decision", tc.lead, err)
			}
		})
	}
}

func TestGrantInstantJudgesDatabaseStampOnApplicationClock(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			stamp := now.Add(tc.lead)
			grant, err := clockGrant(t, now, stamp)
			if tc.admitted != (err == nil) {
				t.Fatal("capability verification with the cross-clock skew", tc.lead, err)
			}
			if !tc.admitted {
				return
			}
			at := grantInstant(now, grant)
			if want := maxTime(now, stamp); !at.Equal(want) {
				t.Fatal("grant judging instant", at, want)
			}
		})
	}
	// A stamp beyond the lead is not moved: the grant check refuses at now.
	if at := grantInstant(time.Time{}, capability.Grant{}); !at.IsZero() {
		t.Fatal("zero grant moved the judging instant")
	}
}

func TestFlowInstantJudgesApplicationFlowOnDatabaseTime(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			_, flow, _, issued := nativeSigninFlowAt(t, now.Add(tc.lead))
			at := flowInstant(now, flow)
			f, _ := flow.Bindings()
			err := flow.Check(at, f.Binding, f.Cookie)
			if tc.admitted && (err != nil || !at.Equal(maxTime(now, issued))) {
				t.Fatal("flow within the maximum lead was refused", at, err)
			}
			if !tc.admitted && (err == nil || !at.Equal(now)) {
				t.Fatal("flow beyond the maximum lead was admitted", at)
			}
		})
	}
}

func TestAssessmentScopeJudgesSignalsAcrossClocks(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			observed := now.Add(tc.lead)
			signals := []risk.Signal{{Name: "status", ObservedAt: observed, ExpiresAt: observed.Add(time.Minute)}, {Name: "unknown"}}
			scope, err := assessmentScope(risk.Context{Tenant: "tenant", Now: now.Add(-time.Hour)}, now, signals)
			if tc.admitted != (err == nil) {
				t.Fatal("signal lead decision", tc.lead, err)
			}
			if tc.admitted && (!scope.Now.Equal(maxTime(now, observed)) || scope.Tenant != "tenant") {
				t.Fatal("assessment instant", scope)
			}
		})
	}
	if stamps := signalStamps([]risk.Signal{{Name: "unknown"}}); len(stamps) != 0 {
		t.Fatal("an unobserved signal contributed a stamp")
	}
}

func TestVerificationInstantJudgesDatabaseVerifiedAt(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			verified := now.Add(tc.lead)
			state := identity.IdentifierState{Verifications: []identity.Verification{{State: identity.VerificationVerified, VerifiedAt: verified}, {State: identity.VerificationPending}}}
			at := verificationInstant(now, state)
			if tc.admitted && !at.Equal(maxTime(now, verified)) || !tc.admitted && !at.Equal(now) {
				t.Fatal("verification judging instant", at)
			}
		})
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

func nativeSigninFlowAt(t *testing.T, issued time.Time) (struct{}, session.PreAuthTransaction, session.DigestKey, time.Time) {
	t.Helper()
	_, original, key, _ := nativeSigninFlow(t)
	f, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	b := f.Binding
	b.ExpiresAt = issued.Add(b.ExpiresAt.Sub(b.IssuedAt))
	b.IssuedAt = issued
	token, err := session.ParseToken("LCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCw")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.PreAuthDigest(key, b)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	return struct{}{}, flow, key, issued
}

func clockSession(t *testing.T, stamped time.Time) session.Session {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	b := func(scope string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: scope, Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), SessionFamily: b("family"), Session: b("session"), Authorization: b("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken("KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSession(session.SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: stamped, LastActivityAt: stamped, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: "bbbbbbbbbbbbbbbbbbbbbb", Tenant: "tenant", Subject: "user", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.signin", Audience: "identity-service", IssuedAt: stamped.Add(-time.Minute), ExpiresAt: stamped.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return original
}

// clockGrant issues a grant the database clock stamped at stamp and verifies
// it on the application clock at now with crossClockVerifySkew.
func clockGrant(t *testing.T, now, stamp time.Time) (capability.Grant, error) {
	t.Helper()
	signerKey, err := capability.NewHMACSHA256Signer("grant-key", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.test", ID: "grant-key", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(context.Background(), capability.Payload{Version: 1, Issuer: "https://identity.test", Audiences: []string{"reset"}, Subject: "user", Tenant: "tenant", Resource: "identity.password/password", Operation: "identity.password.reset-complete", ID: "synthetic-reset", IssuedAt: stamp, NotBefore: stamp, ExpiresAt: stamp.Add(time.Minute), MaxUses: 1}, signerKey, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return capability.Verify(context.Background(), wire, resolver, capability.VerifyOptions{Issuer: "https://identity.test", Now: now, Skew: crossClockVerifySkew, Limits: capability.DefaultLimits()})
}
