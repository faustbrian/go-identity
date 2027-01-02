//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// Seed a stored password-origin record using the existing owned session/factor
// fixture. This proves public native reads/current authority, not comparison,
// challenge creation or completed public password login.
func testPasswordMFASessionRead(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, p MagicLinkAdmissionConfig, validation session.ServiceConfig, original session.Session, request session.GetRequest, issuedToken session.Token) {
	t.Helper()
	s, _ := original.Bindings()
	m, _ := original.MFAAuthentication().Bindings()
	primary, _ := original.MagicLinkAuthentication().Bindings()
	credentialID := "password-mfa-reader-fixture-" + m.Method
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,1,'identity/password',1,true)`, string(s.TenantID), string(s.UserID), credentialID); err != nil {
		t.Fatal(err)
	}
	s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: credentialID, CredentialVersion: 1, Proof: auth.Proof{ID: auth.ProofID(m.PrimaryCommandID), Tenant: string(s.TenantID), Subject: string(s.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: s.Audience, IssuedAt: primary.AuthenticatedAt, ExpiresAt: primary.ValidUntil}}
	record, err := session.NewSessionWithPasswordMFA(s, original.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, payload); err != nil {
		t.Fatal(err)
	}
	defer func() {
		wire, _, err := encodeRecord(original)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, wire); err != nil {
			t.Error(err)
		}
	}()
	for _, corrupt := range []func(map[string]any){
		func(v map[string]any) { delete(v, "MFA") },
		func(v map[string]any) { v["MagicLink"] = map[string]any{} },
		func(v map[string]any) {
			v["Authentication"].(map[string]any)["Proof"].(map[string]any)["Purpose"] = "session-issue"
		},
		func(v map[string]any) { v["Authentication"].(map[string]any)["CredentialID"] = "" },
		func(v map[string]any) { v["MFA"].(map[string]any)["PrimaryCommandID"] = "AgICAgICAgICAgICAgICAg" },
		func(v map[string]any) { v["Schema"] = 12 },
	} {
		var fields map[string]any
		if err := json.Unmarshal(payload, &fields); err != nil {
			t.Fatal(err)
		}
		corrupt(fields)
		malformed, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, malformed)
		var rejected *pgconn.PgError
		if !errors.As(err, &rejected) || rejected.Code != "23514" {
			t.Fatal("malformed password MFA storage admitted", err)
		}
	}
	csrf, err := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 7, Digest: [32]byte{9}})
	if err != nil {
		t.Fatal(err)
	}
	withCSRF, err := session.NewSessionWithPasswordMFAAndCSRF(s, original.MFAAuthentication(), csrf)
	if err != nil {
		t.Fatal(err)
	}
	csrfPayload, _, err := encodeRecord(withCSRF)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, csrfPayload); err != nil {
		t.Fatal("complete password MFA CSRF schema rejected", err)
	}
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: p.GlobalAuthorityID, PolicyNamespace: p.PolicyNamespace, Audience: p.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	c := SessionServiceConfig{Repository: repository, Profile: profile, Validation: validation}
	service, err := NewMFAPasswordSessionService(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Get(ctx, request)
	if err != nil || !result.Authenticated || result.Session.MFAAuthentication() == (session.MFAAuthentication{}) {
		t.Fatal("native password MFA read denied", err)
	}
	t.Run("compact caller reference fences", func(t *testing.T) {
		testPasswordMFARevokeReferences(t, ctx, pool, repository, profile, withCSRF, payload, csrfPayload)
	})
	if trusted, ok := validation.Clock.(clock.Clock); ok {
		t.Run("MFA set caller factor fence", func(t *testing.T) {
			testPasswordMFASetFactorFence(t, ctx, pool, repository, profile, trusted, service, result, request)
		})
	} else {
		t.Fatal("the fixture clock cannot drive native execution")
	}
	if !result.ValidUntil().Equal(validation.Clock.Now().Add(20*time.Second - validation.ClockUncertainty)) {
		t.Fatal("password factor read renewed authority freshness")
	}
	if m.Method == "totp" {
		t.Run("password-TOTP privacy preferences", func(t *testing.T) {
			testPasswordTOTPLastLoginPreferences(t, ctx, pool, c, withCSRF, issuedToken)
		})
		t.Run("administrative reset actor source prepares independent cookies", func(t *testing.T) {
			testAdminMFAResetActorSourcePrepare(t, ctx, pool, c, withCSRF, issuedToken)
		})
		t.Run("active TOTP primary custody", func(t *testing.T) {
			testActiveTOTPPrimaryCustody(t, ctx, pool, c, withCSRF, issuedToken)
		})
	}
	parentObserver, err := NewOriginalPasswordTOTPParentObserver(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	parentReference := OriginalPasswordTOTPParentReference{
		TenantID: s.TenantID, ActorID: s.UserID, SessionID: s.SessionID,
		SessionVersion: s.Version, Lookup: s.Lookup,
	}
	assertParentDenied := func(t *testing.T, reference OriginalPasswordTOTPParentReference) {
		t.Helper()
		observed, err := parentObserver.Observe(ctx, reference)
		if !errors.Is(err, session.ErrUnauthenticated) || observed != (OriginalPasswordTOTPParentObservation{}) {
			t.Fatal("denied original parent returned authority or a non-denial error", err)
		}
	}
	assertCurrentParent := func(t *testing.T) {
		t.Helper()
		if m.Method != "totp" {
			assertParentDenied(t, parentReference)
			return
		}
		now := validation.Clock.Now()
		lifetime, err := withCSRF.Lifetime(now)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := parentObserver.Observe(ctx, parentReference)
		if err != nil || !observed.ReadStartedAt.Equal(now) || !observed.ValidUntil.Equal(result.ValidUntil()) || !observed.ExpiresAt.Equal(lifetime.ExpiresAt) {
			t.Fatal("original password TOTP parent lost bounded observation or effective expiry", err)
		}
	}
	t.Run("original password TOTP parent uses current native authority", func(t *testing.T) {
		assertCurrentParent(t)
		assertCurrentParent(t)
	})
	if m.Method == "totp" {
		for _, substitution := range []struct {
			name   string
			change func(*OriginalPasswordTOTPParentReference)
		}{
			{"actor", func(r *OriginalPasswordTOTPParentReference) { r.ActorID = "other-parent-actor" }},
			{"session version", func(r *OriginalPasswordTOTPParentReference) { r.SessionVersion++ }},
			{"session", func(r *OriginalPasswordTOTPParentReference) { r.SessionID += "-other" }},
		} {
			t.Run("original parent denies substituted "+substitution.name, func(t *testing.T) {
				reference := parentReference
				substitution.change(&reference)
				assertParentDenied(t, reference)
			})
		}
	}
	combined, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: repository, Validation: validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile}})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := combined.Get(ctx, request)
	if err != nil || !selected.Authenticated || selected.Session.MFAAuthentication() == (session.MFAAuthentication{}) || !selected.ValidUntil().Equal(result.ValidUntil()) {
		t.Fatal("combined password reader lost factor or renewed freshness", err)
	}
	withPasskey, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{
		Repository: repository, Validation: validation,
		Admission: SelectedSessionAdmissionConfig{
			SingleFactor: SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile,
			Passkey: &PasskeySessionAdmission{
				Profile:   PasskeyAdmissionConfig{GlobalAuthorityID: p.GlobalAuthorityID, PolicyNamespace: p.PolicyNamespace, Audience: p.Audience, RPNamespace: "rp-a"},
				Authority: &passkeyTestAuthority{},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := withPasskey.Get(ctx, request); err != nil || !got.Authenticated || got.Session.MFAAuthentication() == (session.MFAAuthentication{}) || !got.ValidUntil().Equal(result.ValidUntil()) {
		t.Fatal("passkey selection weakened or replaced password MFA", err)
	}
	ordinary, err := NewSessionService(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if weaker, err := ordinary.Get(ctx, request); err != nil || weaker.Authenticated {
		t.Fatal("password MFA entered single-factor reader", err)
	}
	t.Run("selected organization", func(t *testing.T) {
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, csrfPayload); err != nil {
				t.Error(err)
			}
		}()
		testOrganizationMFAPasswordSession(t, ctx, pool, repository, validation, profile, s, original.MFAAuthentication(), request)
	})
	if _, err = pool.Raw().Exec(ctx, `UPDATE identity.credential_references SET enabled=false WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`, string(s.TenantID), string(s.UserID), credentialID); err != nil {
		t.Fatal(err)
	}
	if denied, err := service.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("disabled password credential still authenticates MFA session", err)
	}
	if denied, err := combined.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("combined reader fell back after credential denial", err)
	}
	if denied, err := withPasskey.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("passkey-selected reader fell back after password credential denial", err)
	}
	t.Run("original parent cannot cache an allow after password disable", func(t *testing.T) {
		assertParentDenied(t, parentReference)
		assertParentDenied(t, parentReference)
	})
	if _, err = pool.Raw().Exec(ctx, `UPDATE identity.credential_references SET enabled=true WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`, string(s.TenantID), string(s.UserID), credentialID); err != nil {
		t.Fatal(err)
	}
	t.Run("original parent rereads restored password authority", assertCurrentParent)
	defer func() {
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=$3::numeric WHERE tenant_id=$1 AND user_id=$2`, string(s.TenantID), string(s.UserID), strconv.FormatUint(m.FactorAuthorityVersion, 10)); err != nil {
			t.Error(err)
		}
	}()
	if _, err = pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(s.TenantID), string(s.UserID)); err != nil {
		t.Fatal(err)
	}
	if denied, err := service.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("changed factor generation still authenticates password MFA", err)
	}
	if denied, err := combined.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("combined reader fell back after factor denial", err)
	}
	if denied, err := withPasskey.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("passkey-selected reader fell back after password factor denial", err)
	}
	t.Run("original parent cannot cache an allow after factor epoch advance", func(t *testing.T) {
		assertParentDenied(t, parentReference)
		assertParentDenied(t, parentReference)
	})
}
