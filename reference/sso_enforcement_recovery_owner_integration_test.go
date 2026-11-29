//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// The caller supplies the original registered owner and enrollment material,
// after real required-v2 activation and before emergency disable. The selected
// configuration in stores.config must be the one that composed features.
func proveReferenceRequiredRecoveryOwnerSignin(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, factor mfa.FactorID, secret []byte) {
	t.Helper()
	if stores.config.Session == nil || stores.config.PasswordSignin == nil || user == "" || factor == "" || len(secret) == 0 {
		t.Fatal("required recovery-owner acceptance needs the selected session configuration and genuine enrollment")
	}
	var enrollmentVersion, authorityVersion, credentialID, credentialVersion string
	var consumedStep int64
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT t.enrollment_version::text,a.version::text,c.credential_id,c.version::text,t.last_step::bigint
 FROM identity_mfa.totp_factors t JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
 JOIN identity_password.credentials c USING(tenant_id,user_id)
 WHERE t.tenant_id=$1 AND t.user_id=$2 AND t.factor_id=$3 AND t.state=2 AND t.confirmed_at IS NOT NULL AND t.last_step IS NOT NULL`,
		otpTenant, string(user), string(factor)).Scan(&enrollmentVersion, &authorityVersion, &credentialID, &credentialVersion, &consumedStep); err != nil {
		t.Fatal("actual recovery-owner password and enrolled TOTP authority unavailable", err)
	}
	beforeSessions, beforeIssuances := referenceRecoveryOwnerSessionIDs(t, ctx, stores, user)

	// proveReplacementPasswordLogin uses the supported +30s skew slot. The
	// original owner's admission already consumed that slot, so wait for real
	// time rather than resetting last_step or weakening the native profile.
	waitForReferenceRecoveryOwnerTOTPSlot(t, ctx, stores, user, factor, consumedStep)
	credential, cookieWire, csrfWire := proveReplacementPasswordLogin(t, ctx, stores, features, client, base, origin, factor, secret)
	defer func() { cookieWire, csrfWire = "", "" }()
	if credential.Kind() != session.CredentialCookie {
		t.Fatal("required recovery-owner signin changed the selected cookie transport")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("selected exported session reader unavailable", err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now().UTC()) != nil {
		t.Fatal("required recovery owner did not obtain freshly admitted session custody", err)
	}
	bound, err := current.Session.Bindings()
	if err != nil || bound.TenantID != otpTenant || bound.UserID != user || bound.SessionID == "" || bound.Version != 1 ||
		bound.Authentication.Kind != session.AuthenticationVerified || bound.Authentication.Proof.Method != "password" ||
		bound.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || string(bound.Authentication.Proof.Subject) != string(user) ||
		bound.Authentication.CredentialID != credentialID || strconv.FormatUint(bound.Authentication.CredentialVersion, 10) != credentialVersion {
		t.Fatal("required recovery-owner session changed the authenticating user or original password credential", err)
	}
	factorBinding, err := current.Session.MFAAuthentication().Bindings()
	if err != nil || factorBinding.Method != "totp" || factorBinding.FactorID != string(factor) ||
		strconv.FormatUint(factorBinding.EnrollmentVersion, 10) != enrollmentVersion ||
		strconv.FormatUint(factorBinding.FactorAuthorityVersion, 10) != authorityVersion ||
		string(factorBinding.PrimaryCommandID) != string(bound.Authentication.Proof.ID) {
		t.Fatal("required recovery-owner session substituted the policy's exact original TOTP authority", err)
	}
	vector, err := bound.Authority.Bindings()
	if err != nil || !vector.Factor.Present || vector.Factor.Binding.Version != factorBinding.FactorAuthorityVersion {
		t.Fatal("required recovery-owner session omitted its current factor authority", err)
	}

	cookie, err := session.ParseToken(cookieWire)
	if err != nil {
		t.Fatal("required recovery-owner response did not retain cookie custody")
	}
	cookieCredential, err := session.NewCredential(session.CredentialCookie, cookie)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := cookieCredential.Digest(stores.config.PasswordSignin.Native.Issuance.LookupKey, string(otpTenant))
	if err != nil || digest != bound.Lookup {
		t.Fatal("required recovery-owner cookie does not possess the newly issued session", err)
	}
	fromCookie, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: cookieCredential})
	if err != nil || !fromCookie.Authenticated || fromCookie.ValidateAt(time.Now().UTC()) != nil {
		t.Fatal("required recovery-owner cookie was not independently admitted by exported Sessions", err)
	}
	cookieBound, err := fromCookie.Session.Bindings()
	if err != nil || cookieBound.SessionID != bound.SessionID || cookieBound.UserID != user || cookieBound.Lookup != bound.Lookup {
		t.Fatal("required recovery-owner cookie selected another session", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal("required recovery-owner response lost synchronizer custody")
	}
	csrfMatches := false
	for _, key := range stores.config.Session.CSRFKeys {
		if current.Session.CSRFState().Check(session.CSRFBinding{TenantID: otpTenant, SessionID: bound.SessionID, SessionVersion: bound.Version}, csrf, key) == nil {
			csrfMatches = true
		}
	}
	if !csrfMatches {
		t.Fatal("required recovery-owner synchronizer is not bound to the new cookie session")
	}

	afterSessions, afterIssuances := referenceRecoveryOwnerSessionIDs(t, ctx, stores, user)
	if slices.Contains(beforeSessions, bound.SessionID) || slices.Contains(beforeIssuances, bound.SessionID) {
		t.Fatal("required recovery-owner signin returned an accidentally pre-existing session")
	}
	wantSessions := append(slices.Clone(beforeSessions), bound.SessionID)
	wantIssuances := append(slices.Clone(beforeIssuances), bound.SessionID)
	slices.Sort(wantSessions)
	slices.Sort(wantIssuances)
	if !slices.Equal(afterSessions, wantSessions) || !slices.Equal(afterIssuances, wantIssuances) {
		t.Fatal("one required recovery-owner signin did not commit exactly one new session and issuance")
	}
	issuances := pgx.Identifier{stores.config.Session.Native.Execution.Repository.Schema, "session_issuances"}.Sanitize()
	command, err := base64.RawURLEncoding.DecodeString(string(factorBinding.CommandID))
	if err != nil {
		t.Fatal("new recovery-owner session lost its completion command", err)
	}
	var committed bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT purpose='identity.mfa.totp-verify' AND command_id=$4
 FROM `+issuances+` WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3`, otpTenant, string(user), bound.SessionID,
		command).Scan(&committed); err != nil || !committed {
		t.Fatal("new recovery-owner session lacks its exact committed TOTP issuance", err)
	}
	var freshStep bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT last_step>$4::numeric FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2`, otpTenant, string(user), string(factor), consumedStep).Scan(&freshStep); err != nil || !freshStep {
		t.Fatal("required recovery-owner login did not consume a genuinely fresh TOTP slot", err)
	}
}

func waitForReferenceRecoveryOwnerTOTPSlot(t *testing.T, ctx context.Context, stores liveStores, user identity.UserID, factor mfa.FactorID, consumed int64) {
	t.Helper()
	deadline := time.Now().Add(31 * time.Second)
	for {
		var last int64
		if err := stores.pool.Raw().QueryRow(ctx, `SELECT last_step::bigint FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2 AND last_step IS NOT NULL`, otpTenant, string(user), string(factor)).Scan(&last); err != nil || last != consumed {
			t.Fatal("original recovery-owner TOTP replay state changed before the new login", err)
		}
		now := time.Now()
		candidate := now.Add(30*time.Second).Unix() / 30
		if candidate > last {
			return
		}
		if candidate != last {
			t.Fatal("original recovery-owner consumed a TOTP slot beyond the selected native skew")
		}
		next := time.Unix(last*30, 0)
		if !next.After(now) || next.After(deadline) {
			t.Fatal("genuine recovery-owner TOTP slot is not available within one native period")
		}
		timer := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal("test context ended before a genuine unconsumed recovery-owner TOTP slot", ctx.Err())
		case <-timer.C:
		}
		timer.Stop()
	}
}

func referenceRecoveryOwnerSessionIDs(t *testing.T, ctx context.Context, stores liveStores, user identity.UserID) ([]string, []string) {
	t.Helper()
	schema := stores.config.Session.Native.Execution.Repository.Schema
	sessions := pgx.Identifier{schema, "sessions"}.Sanitize()
	issuances := pgx.Identifier{schema, "session_issuances"}.Sanitize()
	var sessionIDs, issuanceIDs []string
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT
 ARRAY(SELECT session_id::text FROM `+sessions+` WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id),
 ARRAY(SELECT session_id::text FROM `+issuances+` WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id)`, otpTenant, string(user)).Scan(&sessionIDs, &issuanceIDs); err != nil {
		t.Fatal("read actual recovery-owner session and issuance identities", err)
	}
	return sessionIDs, issuanceIDs
}
