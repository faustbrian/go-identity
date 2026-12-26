//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// sessionOwnedMFAFactor is one confirmed factor of the fixture account: its
// factor ID and the enrollment version a session completed with it records.
type sessionOwnedMFAFactor struct {
	id         string
	enrollment uint64
}

// sessionOwnedMFAFixture is a native password/MFA account with a confirmed
// OTP factor and a confirmed security key under one factor authority, the
// session storage that admits password/OTP and password/security-key records,
// and the histories of the three session-owned admissions.
type sessionOwnedMFAFixture struct {
	ctx        context.Context
	pool       *database.Pool
	repository Config
	profile    IdentifierAdmissionConfig
	validation session.ServiceConfig
	lookup     session.DigestKey
	csrfKey    session.CSRFKey
	policyKey  string
	factors    map[string]sessionOwnedMFAFactor
	authority  uint64
}

const (
	sessionOwnedMFATenant = "guest-tenant"
	sessionOwnedMFAUser   = "mfa-owned-user"
)

func newSessionOwnedMFAFixture(t *testing.T) *sessionOwnedMFAFixture {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}
	install := func(source migrations.Source, from migrations.Version) {
		t.Helper()
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= from {
				exec(step.UpSQL())
			}
		}
	}
	// Factor storage: TOTP roots, factor references, OTP and security keys.
	native := mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 34}, Version: 35}, Version: 36}, Version: 37}
	install(mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{Base: mfapg.OTPFactorMigrationSource{Base: mfapg.FactorReferenceMigrationSource{Base: native, Version: 38}, Version: 39}, Version: 40}, IndexVersion: 41, Version: 42}, 34)
	// Session records: password/OTP (schemas 19/20) and password/security-key
	// (schemas 23/24) on top of the password/MFA record chain.
	const schema = "session_store"
	for _, source := range []migrations.Source{
		CSRFMigrationSource{Schema: schema, Version: 50},
		OTPMigrationSource{Schema: schema, Version: 51},
		CredentialContinuationMigrationSource{Schema: schema, Version: 52},
		MagicLinkMigrationSource{Schema: schema, Version: 53},
		MFAMigrationSource{Schema: schema, Version: 54},
		PasswordMFAMigrationSource{Schema: schema, Version: 55},
		MFARecoveryMigrationSource{Schema: schema, Version: 56},
		MFAOTPRecordMigrationSource{Schema: schema, Version: 57},
		SecurityKeyMFARecordMigrationSource{Schema: schema, PreviousConstraint: "session_record_binding_v9", Version: 58},
		OrganizationMFAPasswordRecordMigrationSource{Schema: schema, PreviousConstraint: "session_record_binding_security_key_mfa_v1", Version: 64},
		OrganizationMFAPasswordFactorRecordMigrationSource{Schema: schema, Version: 67},
	} {
		install(source, 0)
	}
	revocation, err := (RevokeOneMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: schema, Version: 20}, Version: 21}, Version: 62}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(revocation[len(revocation)-1].UpSQL())
	install(OIDCEndSessionMigrationSource{Schema: schema, Version: 100}, 0)
	install(OrganizationSelectionMigrationSource{Schema: schema, Version: 101}, 0)
	if err := lastLoginMethodPreferenceApply(t, ctx, pool,
		LastLoginMethodMigrationSource{Schema: schema, Version: 160, ValidationVersion: 161},
		LastLoginMethodPreferenceMigrationSource{Schema: schema, Version: 163}); err != nil {
		t.Fatal(err)
	}
	installSSOOIDCSessionAccessEffects(t, ctx, pool)

	otp, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	totp, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, sessionOwnedMFATenant, sessionOwnedMFAUser)
	exec(`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password',1,'identity/password',1,true)`, sessionOwnedMFATenant, sessionOwnedMFAUser)
	exec(`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(code,16),'hex'),$1,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES('01','identity.password.signup'),('03','identity.mfa.enable'),('04','identity.mfa.otp-verify'),
 ('05','identity.mfa.security-key-register-options'),('06','identity.mfa.security-key-register-verify')) p(code,purpose)`, sessionOwnedMFATenant)
	exec(`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(repeat(code,16),'hex'),$1,purpose
 FROM (VALUES('01','identity.password.signup'),('03','identity.mfa.enable'),('04','identity.mfa.otp-verify'),
 ('05','identity.mfa.security-key-register-options'),('06','identity.mfa.security-key-register-verify')) p(code,purpose)`, sessionOwnedMFATenant)
	exec(`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES($1,$2,9,3,decode(repeat('01',16),'hex'),'identity.password.signup')`, sessionOwnedMFATenant, sessionOwnedMFAUser)
	exec(`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES($1,$2,'otp-recipient','email','mfa-owned@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z')`, sessionOwnedMFATenant, sessionOwnedMFAUser)
	exec(`INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
 VALUES($1,$2,$3,2,7,8,'email','otp-recipient',3,5,decode(repeat('03',16),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z',decode(repeat('04',16),'hex'),7,8)`,
		sessionOwnedMFATenant, sessionOwnedMFAUser, string(otp))
	// A confirmed TOTP enrollment the recovery-code row names: the old
	// end-session path sent recovery codes to the TOTP fence, which this row
	// would pass, so only the end-session refusal can deny it.
	exec(`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES($1,$2,$3,2,1,1,'SHA1',6,30,0,'Fixture',decode('01','hex'),decode(repeat('03',16),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp())`,
		sessionOwnedMFATenant, sessionOwnedMFAUser, string(totp))
	exec(`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
 VALUES($1,$2,$3,1,8,'example.com','https://login.example.com',1,decode(repeat('09',32),'hex'),decode(repeat('05',16),'hex'),'identity.mfa.security-key-register-options',clock_timestamp()-interval '10 minutes',clock_timestamp()-interval '6 minutes')`,
		sessionOwnedMFATenant, sessionOwnedMFAUser, string(key))
	exec(`INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at)
 VALUES($1,$2,$3,2,$4,8,decode(repeat('06',16),'hex'),'identity.mfa.security-key-register-verify',clock_timestamp()-interval '7 minutes')`,
		sessionOwnedMFATenant, sessionOwnedMFAUser, string(key), []byte("session-owned-security-key"))
	scope := policy.AuthorityScope{TenantID: sessionOwnedMFATenant, PolicyNamespace: "users", SubjectID: sessionOwnedMFAUser}
	if _, err := policy.InitializeAuthority(ctx, pool.Raw(), scope, time.Second); err != nil {
		t.Fatal(err)
	}
	policyKey, err := scope.Key()
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(1, bytes.Repeat([]byte{91}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(7, bytes.Repeat([]byte{92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "guest-deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	return &sessionOwnedMFAFixture{
		ctx: ctx, pool: pool, repository: Config{Schema: schema, MaximumDuration: time.Second}, profile: profile,
		validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}},
		lookup:     lookup, csrfKey: csrfKey, policyKey: policyKey, authority: 9,
		factors: map[string]sessionOwnedMFAFactor{"otp": {id: string(otp), enrollment: 7}, "security-key": {id: string(key), enrollment: 2}, "recovery-code": {id: string(totp), enrollment: 1}},
	}
}

// store persists one active password/MFA session of its own family, completed
// with method's factor at the current factor generation, and returns its
// record, bearer and synchronizer. The session records the factor's confirmed
// enrollment, or a foreign one that only that factor's own fence can refuse.
func (f *sessionOwnedMFAFixture) store(t *testing.T, method string, withCSRF, foreignEnrollment bool) (session.Session, session.Token, session.CSRFToken) {
	t.Helper()
	factor, ok := f.factors[method]
	if !ok {
		t.Fatal("no fixture factor", method)
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	sessionID, familyID := string(newID()), string(newID())
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	primary := newID()
	spec, _ := testSession(t).Bindings()
	spec.TenantID, spec.UserID, spec.SessionID, spec.FamilyID = sessionOwnedMFATenant, sessionOwnedMFAUser, sessionID, familyID
	spec.Version, spec.FamilyVersion, spec.IssuedAt, spec.LastActivityAt = 1, 1, now, now
	spec.Audience = f.profile.Audience
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: auth.ProofID(primary), Tenant: sessionOwnedMFATenant, Subject: sessionOwnedMFAUser, Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: f.profile.Audience, IssuedAt: now.Add(-2 * time.Second), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
	if spec.Lookup, err = token.Digest(f.lookup, sessionOwnedMFATenant); err != nil {
		t.Fatal(err)
	}
	kernelKeys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: f.profile.GlobalAuthorityID, TenantID: sessionOwnedMFATenant}, sessionOwnedMFAUser)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := SessionAuthorityKeys(sessionOwnedMFATenant, sessionOwnedMFAUser, familyID, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(sessionOwnedMFATenant, sessionOwnedMFAUser)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string, version uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: version}
	}
	spec.Authority, err = session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(kernelKeys.Global, 1), Tenant: bind(kernelKeys.Tenant, 1), User: bind(kernelKeys.User, 1), Identifier: bind(kernelKeys.Identifier, 1), Credential: bind(kernelKeys.Credential, 1), Session: bind(sessionKeys.Session, 1), SessionFamily: bind(sessionKeys.Family, 1), Authorization: bind(f.policyKey, 1), Factor: session.OptionalAuthorityBinding{Present: true, Binding: bind(factorKey, f.authority)}})
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := spec.Remember.Bindings()
	enrollment := factor.enrollment
	if foreignEnrollment {
		enrollment++
	}
	completedSpec := session.MFAAuthenticationSpec{CommandID: newID(), PrimaryCommandID: primary, ContinuationID: newID(), ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: factor.id, EnrollmentVersion: enrollment, FactorAuthorityVersion: f.authority, ContinuationVersion: 1, Remember: remember, VerifiedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute)}
	if method == "recovery-code" {
		completedSpec.RecoverySetID, completedSpec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	}
	completed, err := session.NewMFAAuthentication(completedSpec)
	if err != nil {
		t.Fatal(err)
	}
	var record session.Session
	var proof session.CSRFToken
	if withCSRF {
		if proof, err = session.NewCSRFToken(); err != nil {
			t.Fatal(err)
		}
		state, err := proof.Digest(f.csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
		if err != nil {
			t.Fatal(err)
		}
		record, err = session.NewSessionWithPasswordMFAAndCSRF(spec, completed, state)
		if err != nil {
			t.Fatal(method, "password/MFA cookie record", err)
		}
	} else if record, err = session.NewSessionWithPasswordMFA(spec, completed); err != nil {
		t.Fatal(method, "password/MFA bearer record", err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, sessionOwnedMFATenant, familyID, sessionOwnedMFAUser, now.Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8::jsonb)`, sessionOwnedMFATenant, sessionID, sessionOwnedMFAUser, familyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
		t.Fatal(method, "password/MFA session storage", err)
	}
	return record, token, proof
}

// staleFactor advances the account factor generation past every recorded one
// and returns its restoration.
func (f *sessionOwnedMFAFixture) staleFactor(t *testing.T) func() {
	t.Helper()
	move := func(version uint64) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=$3::numeric WHERE tenant_id=$1 AND user_id=$2`, sessionOwnedMFATenant, sessionOwnedMFAUser, strconv.FormatUint(version, 10)); err != nil {
			t.Fatal(err)
		}
	}
	move(f.authority + 1)
	return func() { move(f.authority) }
}

// sessionOwnedStaleCases are the factor changes each admission must deny: an
// account factor generation that moved past the recorded one, and a recorded
// enrollment the factor row no longer has, which only the recorded factor
// kind's own fence reads.
var sessionOwnedStaleCases = []string{"stale generation", "foreign enrollment"}

// staleSession stores the session one stale case denies and returns it with
// the restoration of any account change.
func (f *sessionOwnedMFAFixture) staleSession(t *testing.T, method, stale string, withCSRF bool) (session.Session, session.Token, session.CSRFToken, func() func()) {
	t.Helper()
	record, token, proof := f.store(t, method, withCSRF, stale == "foreign enrollment")
	change := func() func() {
		if stale == "stale generation" {
			return f.staleFactor(t)
		}
		return func() {}
	}
	return record, token, proof, change
}

func (f *sessionOwnedMFAFixture) execution() IssueExecutorConfig {
	return IssueExecutorConfig{Repository: f.repository, Profile: IssueAdmissionConfig(f.profile),
		Coordinator:   kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}},
		Authorization: revokeQueryPolicy{}, Clock: f.validation.Clock, PolicyID: revokeBinding().PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1}
}

// runOwnerWork runs one owner-participant command through the real
// coordinator with the actual audit and lifecycle effects and commits it when
// the participant applies.
func (f *sessionOwnedMFAFixture) runOwnerWork(t *testing.T, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, command identity.Command, op identity.FeatureOperation, action string, life kernel.LifecyclePlan) (identity.CommandResult, error) {
	t.Helper()
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, a, l, owner})
	if err != nil {
		t.Fatal(err)
	}
	x := f.execution()
	configuration := x.Coordinator
	query := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	configuration.QueryPolicy, configuration.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(f.pool, registry, configuration)
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: action, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "session", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "session", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life, Audits: []kernel.AuditPlan{{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := coordinator.ReserveCommand(f.ctx, b, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	work, err := coordinator.Begin(f.ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	provisional, err := coordinator.ApplyFeature(f.ctx, work, command)
	if err != nil {
		return coordinator.Abort(work, err)
	}
	return coordinator.Commit(work, provisional)
}

func sessionOwnedSelfBinding(t *testing.T, s session.SessionSpec, op identity.FeatureOperation) identity.CommandBinding {
	t.Helper()
	b := revokeBinding()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b.CommandID, b.CorrelationID = id, string(id)
	b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return b
}

// The last-login preference, organization selection and OIDC end-session
// admissions accept a password/MFA session completed with an OTP or a
// security key at its recorded factor state, committing their real Work, and
// deny a session whose account factor generation has moved or whose recorded
// enrollment the factor no longer has.
func TestSessionOwnedAdmissionsAcceptOTPAndSecurityKeySessionsPostgres(t *testing.T) {
	f := newSessionOwnedMFAFixture(t)
	for _, method := range []string{"otp", "security-key"} {
		t.Run(method, func(t *testing.T) {
			t.Run("last-login preference", func(t *testing.T) { testSessionOwnedMFALastLoginPreference(t, f, method) })
			t.Run("organization selection", func(t *testing.T) { testSessionOwnedMFAOrganizationSelection(t, f, method) })
			t.Run("OIDC end-session", func(t *testing.T) { testSessionOwnedMFAOIDCEndSession(t, f, method) })
		})
	}
}

func testSessionOwnedMFALastLoginPreference(t *testing.T, f *sessionOwnedMFAFixture, method string) {
	t.Helper()
	reader, err := NewMFAPasswordSessionService(f.pool, SessionServiceConfig{Repository: f.repository, Profile: f.profile, Validation: f.validation})
	if err != nil {
		t.Fatal(err)
	}
	namespace := "owned-" + method
	privacy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: namespace, NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password"}, Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	execution := f.execution()
	executor, err := NewPasswordTOTPLastLoginMethodPreferenceExecutor(f.pool, LastLoginMethodPreferenceExecutorConfig{Execution: execution, Sessions: reader, Policy: privacy, CSRFKeys: []session.CSRFKey{f.csrfKey}})
	if err != nil {
		t.Fatal(err)
	}
	read := func(token session.Token) (session.GetResult, error) {
		t.Helper()
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return reader.Get(f.ctx, session.GetRequest{TenantID: sessionOwnedMFATenant, Credential: credential})
	}
	prepare := func(token session.Token, proof session.CSRFToken) session.LastLoginMethodPreference {
		t.Helper()
		caller, err := read(token)
		if err != nil || !caller.Authenticated {
			t.Fatal(method, "current password/MFA cookie did not authenticate", err)
		}
		op, _ := session.LastLoginMethodOptIn.Operation()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.CommandBinding{TenantID: sessionOwnedMFATenant, UserID: sessionOwnedMFAUser, ActorID: sessionOwnedMFAUser, ActorKind: authorization.SubjectUser,
			CommandID: id, CorrelationID: string(id), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion}
		request, err := reader.PrepareLastLoginMethodPreference(caller, binding, session.LastLoginMethodOptIn, privacy, proof, f.csrfKey)
		if err != nil {
			t.Fatal(method, "prepare preference", err)
		}
		return request
	}
	consent := func(want bool) {
		t.Helper()
		observation, got, err := executor.native.ReadLastLoginMethod(f.ctx, sessionOwnedMFATenant, sessionOwnedMFAUser, namespace, "notice-v1")
		if err != nil || got != want || observation != (session.LastLoginMethodObservation{}) {
			t.Fatal(method, "unexpected preference consent", got, want, err)
		}
	}
	for _, stale := range sessionOwnedStaleCases {
		_, token, proof, change := f.staleSession(t, method, stale, true)
		if stale == "foreign enrollment" {
			// The password/MFA reader already reads the recorded factor's
			// enrollment, so no preference request can be prepared for it.
			if caller, err := read(token); err != nil || caller.Authenticated {
				t.Fatal(method, "password/MFA reader admitted a foreign factor enrollment", err)
			}
			continue
		}
		request := prepare(token, proof)
		restore := change()
		result, err := executor.Execute(f.ctx, request)
		restore()
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(method, "preference admitted a session with a", stale, result.Outcome, err)
		}
		consent(false)
	}
	// Discriminating row: after the request is prepared, change only the
	// factor's own row, which only this factor kind's fence reads; the account
	// generation stays put, so a denial proves that fence ran.
	{
		_, token, proof := f.store(t, method, true, false)
		request := prepare(token, proof)
		restore := f.moveOwnFactorVersion(t, method)
		result, err := executor.Execute(f.ctx, request)
		restore()
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(method, "preference admitted a session whose factor row moved", result.Outcome, err)
		}
		consent(false)
	}
	_, token, proof := f.store(t, method, true, false)
	result, err := executor.Execute(f.ctx, prepare(token, proof))
	if err != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(method, "preference refused a session at its recorded factor", result.Outcome, err)
	}
	consent(true)
}

// moveOwnFactorVersion changes only the recorded factor row, which only this
// factor kind's fence reads, and returns its restoration. An OTP factor's
// enrollment_version moves; a security-key factor's row_version is pinned by
// its check, so the row is set aside instead.
func (f *sessionOwnedMFAFixture) moveOwnFactorVersion(t *testing.T, method string) func() {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(method, "change the factor's own row", err)
		}
	}
	switch method {
	case "otp":
		const move = `UPDATE identity_mfa.otp_factors SET enrollment_version=enrollment_version+$3 WHERE tenant_id=$1 AND user_id=$2`
		exec(move, sessionOwnedMFATenant, sessionOwnedMFAUser, 1)
		return func() { exec(move, sessionOwnedMFATenant, sessionOwnedMFAUser, -1) }
	case "security-key":
		exec(`CREATE TABLE public.identity_test_security_key_aside AS SELECT * FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2`, sessionOwnedMFATenant, sessionOwnedMFAUser)
		exec(`DELETE FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2`, sessionOwnedMFATenant, sessionOwnedMFAUser)
		restored := false
		restore := func() {
			if restored {
				return
			}
			restored = true
			exec(`INSERT INTO identity_mfa.security_key_factors SELECT * FROM public.identity_test_security_key_aside`)
			exec(`DROP TABLE public.identity_test_security_key_aside`)
		}
		// Restore the row even when the test fails before the caller does.
		t.Cleanup(restore)
		return restore
	}
	t.Fatal("no own factor row for", method)
	return nil
}

func testSessionOwnedMFAOrganizationSelection(t *testing.T, f *sessionOwnedMFAFixture, method string) {
	t.Helper()
	effect, err := NewOrganizationMFASelectionEffect(f.repository, OrganizationPasswordSessionAdmission{Profile: f.profile, Authority: selectedOrganizationOwnerSeam{}})
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewRepository(f.pool, f.repository)
	if err != nil {
		t.Fatal(err)
	}
	op := session.OrganizationSelectionOperation()
	// With the organization factor record history installed, OTP and
	// security-key sessions select an organization like TOTP ones; the stale
	// rows clear, the committed row selects.
	run := func(source session.Session, organization string) (identity.CommandResult, session.Session, error) {
		t.Helper()
		s, _ := source.Bindings()
		b := sessionOwnedSelfBinding(t, s, op)
		selection := session.ActiveOrganizationSelection{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: session.SessionVersion(s.Version)}
		if organization != "" {
			selection.OrganizationID, selection.Authority = organization, session.AuthorityBinding{ScopeKey: "organization:owner-seam-a", Version: 9}
		}
		transition, err := session.NewOrganizationSelectionCommand(b, source, selection)
		if err != nil {
			t.Fatal(method, "organization selection command", err)
		}
		fields, err := OrganizationSelectionFields(transition, time.Now().UTC().Add(19*time.Second).Truncate(time.Microsecond))
		if err != nil {
			t.Fatal(err)
		}
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		p := &organizationSelectionOwnerPhase{effect: effect, command: command}
		result, err := f.runOwnerWork(t, p, b, command, op, "identity.organization.change_active", kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1})
		spec, _ := transition.Bindings()
		return result, spec.Successor, err
	}
	for _, stale := range sessionOwnedStaleCases {
		source, _, _, change := f.staleSession(t, method, stale, false)
		s, _ := source.Bindings()
		original, _, err := encodeRecord(source)
		if err != nil {
			t.Fatal(err)
		}
		restore := change()
		result, _, err := run(source, "")
		restore()
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(method, "organization selection admitted a session with a", stale, result.Outcome, err)
		}
		if stored, err := native.Get(f.ctx, s.TenantID, s.SessionID); err != nil {
			t.Fatal(err)
		} else if got, _, _ := encodeRecord(stored.Session); !bytes.Equal(got, original) {
			t.Fatal(method, "denied selection changed the session", stale)
		}
	}
	source, _, _ := f.store(t, method, false, false)
	s, _ := source.Bindings()
	result, successor, err := run(source, "selected-a")
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(method, "organization selection refused a session at its recorded factor", result.Outcome, err)
	}
	if next, _ := successor.Bindings(); true {
		if vector, _ := next.Authority.Bindings(); !vector.Organization.Present || vector.ActiveOrganizationID != "selected-a" {
			t.Fatal(method, "the committed selection did not select the organization")
		}
	}
	stored, err := native.Get(f.ctx, s.TenantID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := encodeRecord(stored.Session)
	want, _, _ := encodeRecord(successor)
	storedFactor, storedErr := stored.Session.MFAAuthentication().Bindings()
	sourceFactor, _ := source.MFAAuthentication().Bindings()
	if !bytes.Equal(got, want) || storedErr != nil || storedFactor != sourceFactor {
		t.Fatal(method, "committed selection did not store the exact successor with its factor")
	}
}

func testSessionOwnedMFAOIDCEndSession(t *testing.T, f *sessionOwnedMFAFixture, method string) {
	t.Helper()
	effect, err := NewOIDCEndSessionEffect(f.repository, f.profile)
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewRepository(f.pool, f.repository)
	if err != nil {
		t.Fatal(err)
	}
	op := oidcEndSessionOperation()
	run := func(source session.Session) (identity.CommandResult, error) {
		t.Helper()
		s, _ := source.Bindings()
		fields, err := OIDCEndSessionFields(source, time.Now().UTC().Add(19*time.Second).Truncate(time.Microsecond))
		if err != nil {
			t.Fatal(method, "end-session fields", err)
		}
		b := sessionOwnedSelfBinding(t, s, op)
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		p := &oidcEndSessionOwnerPhase{effect: effect, command: command, source: source}
		return f.runOwnerWork(t, p, b, command, op, "identity.oauth_server.end_session", kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1})
	}
	for _, stale := range sessionOwnedStaleCases {
		source, _, _, change := f.staleSession(t, method, stale, false)
		s, _ := source.Bindings()
		restore := change()
		result, err := run(source)
		restore()
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(method, "end-session admitted a session with a", stale, result.Outcome, err)
		}
		if stored, err := native.Get(f.ctx, s.TenantID, s.SessionID); err != nil || stored.Revoked {
			t.Fatal(method, "denied end-session revoked the session", stale, err)
		}
	}
	if method == "otp" {
		// A stored recovery-code session never reaches end-session, even
		// though the TOTP enrollment it names is confirmed and current.
		recovery, _, _ := f.store(t, "recovery-code", false, false)
		spec, _ := recovery.Bindings()
		result, err := run(recovery)
		var denied identity.ForbiddenError
		if !errors.As(err, &denied) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("end-session admitted a recovery-code session", result.Outcome, err)
		}
		if got, err := native.Get(f.ctx, spec.TenantID, spec.SessionID); err != nil || got.Revoked {
			t.Fatal("denied recovery-code end-session revoked the session", err)
		}
	}
	source, _, _ := f.store(t, method, false, false)
	s, _ := source.Bindings()
	result, err := run(source)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(method, "end-session refused a session at its recorded factor", result.Outcome, err)
	}
	if stored, err := native.Get(f.ctx, s.TenantID, s.SessionID); err != nil || !stored.Revoked || stored.FamilyRevoked {
		t.Fatal(method, "committed end-session did not revoke exactly the session", err)
	}
	if was, err := native.OIDCEndSessionRevoked(f.ctx, s.TenantID, s.UserID, s.SessionID); err != nil || !was {
		t.Fatal(method, "end-session disposition missing", err)
	}
}
