//go:build integration

package mfapostgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// oauthIssuerMethodRecord is a completed password/MFA session for user whose
// factor binding names the native factor scope, so only the recorded method,
// factor and versions vary between rows.
func oauthIssuerMethodRecord(t *testing.T, user identity.UserID, method, factorID string, enrollment, authority uint64) session.Session {
	t.Helper()
	record := passwordMFALocaleFactorSession(t, method, factorID, enrollment, authority)
	s, _ := record.Bindings()
	s.TenantID, s.UserID, s.Authentication.Proof.Tenant, s.Authentication.Proof.Subject = "tenant-a", user, "tenant-a", string(user)
	vector, _ := s.Authority.Bindings()
	key, err := FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor.Binding.ScopeKey = key
	s.Authority, _ = session.NewAuthoritySnapshot(vector)
	record, err = session.NewSessionWithPasswordMFA(s, record.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// proveOAuthIssuerMethod runs the issuer's authorize and managed client-create
// Work and its introspection read against the native factor tables: the recorded factor
// admits both, and another factor generation or enrollment denies both.
func proveOAuthIssuerMethod(t *testing.T, ctx context.Context, pool *database.Pool, user identity.UserID, method, factorID string, enrollment, authority uint64) {
	t.Helper()
	authorize := sessionOwnedConsumer{"issuer authorize",
		identity.FeatureOperation{Owner: "oauth-server", OperationID: "identity.oauth-server.authorize", SchemaID: "identity.oauth-server.authorize.public-password-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}, "grant-a",
		kernel.LifecyclePlan{EventType: "grant.created.v1", BeforeVersion: 0, AfterVersion: 1}}
	revoke := authorize
	revoke.name, revoke.life = "issuer revocation", kernel.LifecyclePlan{EventType: "grant.revoked.v1", BeforeVersion: 3, AfterVersion: 4}
	clientCreate := sessionOwnedConsumer{"issuer client create",
		identity.FeatureOperation{Owner: "oauth-server", OperationID: "identity.oauth-server.client-create", SchemaID: "identity.oauth-server.client-create.public-password-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		kernel.ContributorDescriptor{Owner: "oauth-server/postgres", ContractID: "identity.oauth-server", Version: 1}, "managed-client",
		kernel.LifecyclePlan{EventType: "oauth_client.created.v1", BeforeVersion: 0, AfterVersion: 1}}
	for _, c := range []struct {
		name                   string
		enrollment, generation uint64
		admit                  bool
	}{
		{"recorded factor", enrollment, authority, true},
		{"other factor generation", enrollment, authority + 1, false},
		{"other enrollment", enrollment + 1, authority, false},
	} {
		record := oauthIssuerMethodRecord(t, user, method, factorID, c.enrollment, c.generation)
		fence := func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, _ identity.UserID) error {
			return RequireOAuthIssuerSessionFactors(ctx, w, owner, record)
		}
		workErr := runSessionOwnedFenceFor(t, ctx, pool, authorize, user, fence)
		clientErr := runSessionOwnedFenceFor(t, ctx, pool, clientCreate, user, fence)
		readErr := ReadOAuthIssuerSessionFactors(ctx, pool, record, time.Second)
		if c.admit {
			if workErr != nil || clientErr != nil || readErr != nil {
				t.Fatal(method, c.name, "refused the recorded factor", workErr, clientErr, readErr)
			}
			if err := runSessionOwnedFenceFor(t, ctx, pool, revoke, user, fence); err == nil {
				t.Fatal(method, "revocation Work acquired issuer factor authority")
			}
			continue
		}
		var forbidden identity.ForbiddenError
		if workErr == nil || clientErr == nil || !errors.As(readErr, &forbidden) {
			t.Fatal(method, c.name, "admitted a changed factor", workErr, clientErr, readErr)
		}
	}
}

func TestOAuthIssuerSessionFactorsFenceEveryMethodPostgres(t *testing.T) {
	t.Run("totp", func(t *testing.T) {
		ctx, pool, _ := newOAuthSigninFactorStore(t)
		if _, err := pool.Raw().Exec(ctx, totpFactorSQL); err != nil {
			t.Fatal("install native factor history", err)
		}
		seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
		t.Cleanup(stopSeed)
		// The signin store already owns user-a, so the factor belongs to its own user.
		seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "issuer-owner", time.Now().UTC().Truncate(time.Microsecond))
		var factorID, enrollment, generation string
		if err := pool.Raw().QueryRow(ctx, `SELECT t.factor_id,t.enrollment_version::text,a.version::text FROM identity_mfa.totp_factors t
 JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id) WHERE t.tenant_id='tenant-a' AND t.user_id='issuer-owner'`).Scan(&factorID, &enrollment, &generation); err != nil {
			t.Fatal(err)
		}
		e, _ := strconv.ParseUint(enrollment, 10, 64)
		g, _ := strconv.ParseUint(generation, 10, 64)
		proveOAuthIssuerMethod(t, ctx, pool, "issuer-owner", "totp", factorID, e, g)
	})
	t.Run("otp", func(t *testing.T) {
		f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
		const seedSQL = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a','user-a',9,1,decode(repeat('01',16),'hex'),'identity.password.signup');
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-a','user-a','otp-recipient','email','otp@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(repeat(code,16),'hex'),'tenant-a',purpose
 FROM (VALUES('03','identity.mfa.enable'),('04','identity.mfa.otp-verify')) p(code,purpose);
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
 VALUES('tenant-a','user-a','BgYGBgYGBgYGBgYGBgYGBg',2,7,8,'email','otp-recipient',3,5,
 decode(repeat('03',16),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z',decode(repeat('04',16),'hex'),7,8);`
		if _, err := f.pool.Raw().Exec(f.ctx, seedSQL); err != nil {
			t.Fatal("seed the original OTP enrollment and recipient", err)
		}
		proveOAuthIssuerMethod(t, f.ctx, f.pool, "user-a", "otp", "BgYGBgYGBgYGBgYGBgYGBg", 7, 9)
	})
	t.Run("security-key", func(t *testing.T) {
		signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f := newSecurityKeyEnrollmentFixture(t)
		f.signin(t, signer, []byte("oauth-issuer-security-key"), []string{"security-key"})
		var factorID, row, generation string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT f.factor_id,f.row_version::text,a.version::text FROM identity_mfa.security_key_factors f
 JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id) WHERE f.tenant_id='tenant-a' AND f.user_id='user-a'`).Scan(&factorID, &row, &generation); err != nil {
			t.Fatal(err)
		}
		e, _ := strconv.ParseUint(row, 10, 64)
		g, _ := strconv.ParseUint(generation, 10, 64)
		proveOAuthIssuerMethod(t, f.ctx, f.pool, "user-a", "security-key", factorID, e, g)
	})
}
