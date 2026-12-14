//go:build integration

package mfapostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	outbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// The original primary and provisional session rows are explicit fixture seams,
// not password authentication or public login. The existing native encrypted
// TOTP owner, child consumption, coordinator, audit/outbox and rollback are real.
type trustedDeviceIssuePhase struct {
	totpCompletionPhase
	issuer       *TrustedDeviceTOTPCompletionIssuer
	token        session.Token
	deviceID     mfa.TrustedDeviceID
	issued       TrustedDeviceIssueReceipt
	record       session.Session
	issueElapsed time.Duration
}

func newTrustedDeviceIssuePhase(t *testing.T, native totpCompletionPhase) *trustedDeviceIssuePhase {
	t.Helper()
	key, err := session.NewTrustedDeviceLookupKey(1, []byte("fixture-independent-device-key-v1"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewTrustedDeviceTOTPCompletionIssuer(TrustedDeviceIssueConfig{Deployment: "fixture", SessionSchema: "trusted_issue_session", Policy: policy, LookupKey: key, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return &trustedDeviceIssuePhase{totpCompletionPhase: native, issuer: issuer, token: token, deviceID: mfa.TrustedDeviceID(id)}
}

func (p *trustedDeviceIssuePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	_, _, _, err := w.FeatureScope(p)
	return err
}

func (p *trustedDeviceIssuePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.calls++
	locked, err := LockTOTPCompletion(ctx, w, p, c, p.snapshot)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.completed = locked
	meta, now, err := locked.VerificationState()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	code, ok := c.OneTimeCode()
	if !ok {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	step, err := p.verifier.Verify(ctx, p.secret, code, meta.Profile, []byte("fixture/native-completion/key-v1"), now, meta.Replay)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := p.issuer.Issue(ctx, w, p, c, locked, TrustedDeviceIssueInput{}); err == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := RecordTOTPCompletion(ctx, w, p, locked, step); err != nil {
		return identity.FeatureReceipt{}, err
	}
	scope, factor, primary, err := RequireRecordedTOTPCompletion(ctx, w, p, c, locked)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	record, err := trustedDeviceFixtureSession(c, scope, factor, primary, now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.record = record
	input := TrustedDeviceIssueInput{TrustDevice: true, ID: p.deviceID, Token: p.token, Session: record, ExpiresAt: now.Add(30 * 24 * time.Hour)}
	// A structurally valid session with no physical original issuance is denied.
	if _, err := p.issuer.Issue(ctx, w, p, c, locked, input); err == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	s, _ := record.Bindings()
	payload, err := trustedDeviceFixtureSessionJSON(record)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	lifetime, err := record.Lifetime(now)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.Exec(ctx, `INSERT INTO trusted_issue_session.families VALUES($1,$2,$3,1,'active')`, string(s.TenantID), s.FamilyID, string(s.UserID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := w.Exec(ctx, `INSERT INTO trusted_issue_session.sessions VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8::jsonb)`, string(s.TenantID), s.SessionID, string(s.UserID), s.FamilyID, int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], lifetime.ExpiresAt.UTC().Format(trustedDeviceTimeLayout), string(payload)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	digest := sha256.Sum256(payload)
	if _, err := w.Exec(ctx, `INSERT INTO trusted_issue_session.session_issuances VALUES($1,$2,'identity.mfa.totp-verify',$3,$4,$5,$6)`, string(s.TenantID), mustContinuationCommandBytes(string(factorCommand(c))), string(s.UserID), s.SessionID, s.FamilyID, digest[:]); err != nil {
		return identity.FeatureReceipt{}, err
	}
	for _, denial := range []string{"unselected", "submicrosecond-expiry", "over-policy-expiry"} {
		invalid := input
		switch denial {
		case "unselected":
			invalid.TrustDevice = false
		case "submicrosecond-expiry":
			invalid.ExpiresAt = invalid.ExpiresAt.Add(-time.Nanosecond)
		case "over-policy-expiry":
			invalid.ExpiresAt = invalid.ExpiresAt.Add(time.Microsecond)
		}
		p.checkpoint = denial
		if _, err := p.issuer.Issue(ctx, w, p, c, locked, invalid); err == nil {
			return identity.FeatureReceipt{}, identity.ForbiddenError{}
		}
	}
	p.checkpoint = "issue"
	issueStarted := time.Now()
	p.issued, err = p.issuer.Issue(ctx, w, p, c, locked, input)
	p.issueElapsed = time.Since(issueStarted)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := p.issuer.Issue(ctx, w, p, c, locked, input); err == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	feature, _ := c.Feature()
	return identity.FeatureReceipt{Operation: feature.Operation}, nil
}

func factorCommand(c identity.Command) identity.CommandID {
	f, _ := c.Feature()
	return f.Binding.CommandID
}

// A test-owned provisional projection exercises only consumed public fields.
// It deliberately does not duplicate or claim the native session codec.
func trustedDeviceFixtureSessionJSON(record session.Session) ([]byte, error) {
	s, err := record.Bindings()
	if err != nil {
		return nil, err
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return nil, err
	}
	authority, _ := s.Authority.Bindings()
	remember, _ := s.Remember.Bindings()
	return json.Marshal(map[string]any{
		"TenantID": s.TenantID, "UserID": s.UserID, "SessionID": s.SessionID, "FamilyID": s.FamilyID,
		"Version": s.Version, "FamilyVersion": s.FamilyVersion, "Authentication": s.Authentication,
		"MFA": m, "Authority": authority, "Remember": remember, "IssuedAt": s.IssuedAt.UTC(), "LastActivityAt": s.LastActivityAt.UTC(),
	})
}

func trustedDeviceFixtureSession(c identity.Command, scope mfa.ContinuationSpec, factor TOTPFactorMetadata, primary identity.CommandID, now time.Time) (session.Session, error) {
	feature, _ := c.Feature()
	factorKey, err := FactorAuthorityKey(scope.TenantID, identity.UserID(scope.SubjectID))
	if err != nil {
		return session.Session{}, err
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global:        trustedDeviceFixtureBinding("global", scope.TenantID, scope.SubjectID),
		Tenant:        trustedDeviceFixtureBinding("tenant", scope.TenantID, scope.SubjectID),
		User:          trustedDeviceFixtureBinding("user", scope.TenantID, scope.SubjectID),
		Identifier:    trustedDeviceFixtureBinding("identifier", scope.TenantID, scope.SubjectID),
		Credential:    trustedDeviceFixtureBinding("credential", scope.TenantID, scope.SubjectID),
		SessionFamily: trustedDeviceFixtureBinding("family", scope.TenantID, scope.SubjectID),
		Session:       trustedDeviceFixtureBinding("session", scope.TenantID, scope.SubjectID),
		Authorization: trustedDeviceFixtureBinding("authorization", scope.TenantID, scope.SubjectID),
		Factor:        session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: factor.FactorAuthorityVersion}},
	})
	if err != nil {
		return session.Session{}, err
	}
	remember, _ := scope.RememberPolicy.Bindings()
	metadata, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: feature.Binding.CommandID, PrimaryCommandID: primary, ContinuationID: identity.CommandID(scope.ID), ContinuationScopeDigest: factor.ScopeDigest, Method: "totp", FactorID: factor.FactorID, EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.FactorAuthorityVersion, ContinuationVersion: scope.Version, Remember: remember, VerifiedAt: now, ValidUntil: scope.ExpiresAt})
	if err != nil {
		return session.Session{}, err
	}
	return session.NewSessionWithPasswordMFA(session.SessionSpec{SessionID: string(feature.Binding.CommandID), FamilyID: string(feature.Binding.CommandID), TenantID: scope.TenantID, UserID: identity.UserID(scope.SubjectID), Audience: scope.Audience, Version: 1, FamilyVersion: 1, Remember: scope.RememberPolicy, Authority: authority, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "fixture-password", CredentialVersion: 1, Proof: auth.Proof{ID: auth.ProofID(primary), Tenant: string(scope.TenantID), Subject: string(scope.SubjectID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: scope.Audience, IssuedAt: scope.IssuedAt, ExpiresAt: scope.PrimaryProofExpiresAt}}, IssuedAt: now, LastActivityAt: now}, metadata)
}

func trustedDeviceFixtureBinding(dimension string, tenant identity.TenantID, subject identity.SubjectID) session.AuthorityBinding {
	return session.AuthorityBinding{
		ScopeKey: fmt.Sprintf("fixture/%s/%d:%s/%d:%s", dimension, len(tenant), tenant, len(subject), subject),
		Version:  1,
	}
}

func installTrustedDeviceIssueFixture(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (TrustedDeviceIssueMigrationSource{Version: 101}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Independent per-outcome databases are not needed: only the first mode installs.
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.trusted_devices') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if installed {
		return
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA trusted_issue_session;
 CREATE TABLE trusted_issue_session.families(tenant_id text,family_id text,user_id text,version numeric,state text,PRIMARY KEY(tenant_id,family_id));
 CREATE TABLE trusted_issue_session.sessions(tenant_id text,session_id text,user_id text,family_id text,version numeric,family_version numeric,state text,digest_version bigint,digest bytea,expires_at text,record jsonb,PRIMARY KEY(tenant_id,session_id));
 CREATE TABLE trusted_issue_session.session_issuances(tenant_id text,command_id bytea,purpose text,user_id text,session_id text,family_id text,record_digest bytea,PRIMARY KEY(tenant_id,command_id));`); err != nil {
		t.Fatal(err)
	}
	var columns string
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(column_name,',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='trusted_devices'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(columns, "token") || strings.Contains(columns, "bearer") {
		t.Fatal("durable device retained raw token storage")
	}
}

// Each outcome needs its own enrolled factor: a successful native completion
// consumes the current TOTP step, even when the next primary flow is distinct.
func newTrustedDeviceFixtureFactor(t *testing.T, ctx context.Context, pool *database.Pool, crypto *envelope.Service) string {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := mustContinuationCommandBytes(string(id))
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.mfa.enable',$2,1,decode('01','hex'))`, command, make([]byte, 32)); err != nil {
		t.Fatal("fixture enrollment command", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.enable')`, command); err != nil {
		t.Fatal("fixture enrollment journal", err)
	}
	profile := mfa.TOTPProfile{Algorithm: "SHA1", Digits: 8, Period: 30 * time.Second, Issuer: "Example"}
	binding, err := totpEncryptionContext("tenant-a", "mfa-user", string(id), 1, profile)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: []byte("12345678901234567890"), KeyReference: "totp-test-v1", Context: binding})
	if err != nil {
		t.Fatal("factor encryption unavailable")
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	now := time.Now().UTC()
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES('tenant-a','mfa-user',$1,2,1,1,'SHA1',8,30,0,'Example',$2,$3,'identity.mfa.enable',$4,$5,$4)`, string(id), wire, command, now, now.Add(5*time.Minute)); err != nil {
		t.Fatal("confirmed encrypted factor rejected", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=active_factors+1 WHERE tenant_id='tenant-a' AND user_id='mfa-user'`); err != nil {
		t.Fatal("fixture factor count", err)
	}
	return string(id)
}

func testNativeTrustedDeviceIssue(t *testing.T, ctx context.Context, pool *database.Pool, repo *kernel.Repository, auditing *auditpg.IdentityContributor, lifecycle *outbox.Contributor, proof capability.Proof, issuer *capabilitypg.Issuer, issuerURL, factorID string, crypto *envelope.Service, primary identity.CommandID, denyCommit bool) {
	t.Helper()
	installTrustedDeviceIssueFixture(t, ctx, pool)
	grant, _, replayVersion, err := issuer.ReadIssuanceOrigin(ctx, pool, proof, "identity.mfa.complete")
	if err != nil {
		t.Fatal("original child unavailable", err)
	}
	reader, err := NewTOTPFactorReader(pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := reader.Read(ctx, grant, issuerURL, factorID)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := snapshot.Envelope()
	encryptionContext, _ := snapshot.EncryptionContext()
	plain, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: encryptionContext})
	if err != nil {
		t.Fatal("factor decryption unavailable")
	}
	secret, err := password.NewSecret(plain)
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	verifier, err := mfa.NewTOTPVerifier([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := reader.continuation.Read(ctx, grant, issuerURL)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := continuation.Bindings()
	digest, _ := continuation.ScopeDigest()
	mode := "commit"
	if denyCommit {
		mode = "late-denial"
	}
	// A terminally aborted capability reservation is deliberately not revived.
	// The owning test issues a different original challenge for each outcome.
	for _, mode := range []string{mode} {
		t.Run(mode, func(t *testing.T) {
			var now time.Time
			if err := pool.Raw().QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			meta, _ := snapshot.Metadata()
			// Keep the real enrolled zero-skew policy and immutable submitted
			// code. Wait outside SQL if preparation would straddle a boundary.
			untilNext := time.Duration(int64(meta.Profile.Period) - now.UnixNano()%int64(meta.Profile.Period))
			if untilNext < 3*time.Second {
				timer := time.NewTimer(untilNext + 100*time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					t.Fatal(ctx.Err())
				case <-timer.C:
				}
				if err := pool.Raw().QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
					t.Fatal(err)
				}
			}
			var moving [8]byte
			binary.BigEndian.PutUint64(moving[:], uint64(now.Unix()/int64(meta.Profile.Period/time.Second)))
			mac := hmac.New(sha1.New, []byte("12345678901234567890"))
			_, _ = mac.Write(moving[:])
			hash := mac.Sum(nil)
			offset := hash[len(hash)-1] & 15
			code, err := auth.NewOneTimeCode(fmt.Sprintf("%08d", (binary.BigEndian.Uint32(hash[offset:offset+4])&0x7fffffff)%100000000))
			clear(hash)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := identity.NewCommandID()
			b := identity.CommandBinding{CommandID: id, TenantID: s.TenantID, AnonymousFlowID: string(s.SourcePreAuthID), ActorID: "mfa-actor", ActorKind: authorization.SubjectUser, OperationID: "identity.mfa.totp-verify", SchemaID: "mfa-totp-verify", SchemaVersion: 1, PolicyID: "test-policy", PolicyVersion: 1, CorrelationID: "mfa-complete"}
			child, err := issuer.PrepareMFAConsumption(ctx, b, identity.UserID(s.SubjectID), identity.CommandID(s.ID), digest, issuerURL, proof, grant.EnvelopeDigest(), replayVersion)
			if err != nil {
				t.Fatal(err)
			}
			op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
			command, err := identity.NewFeatureOneTimeCodePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "proof-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: child.CapabilityID}}, {Name: "mfa.trust-device", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}}}}, code, bearerauth.NewBearerCredential(strings.Repeat("A", 43)))
			if err != nil {
				t.Fatal(err)
			}
			completion := kernel.MFACompletionPlan{ID: identity.CommandID(s.ID), UserID: identity.UserID(s.SubjectID), ScopeDigest: digest, PolicyVersion: s.PolicyVersion, FactorVersion: s.FactorVersion, ContinuationVersion: s.Version}
			native := totpCompletionPhase{totpAttemptPhase: totpAttemptPhase{command: command, child: child, completion: completion, snapshot: snapshot, secret: secret, verifier: verifier}, primary: primary, denyCommit: mode == "late-denial"}
			phase := newTrustedDeviceIssuePhase(t, native)
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, auditing, lifecycle, phase, capabilitypg.NewParticipant()})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {2}}})
			if err != nil {
				t.Fatal(err)
			}
			builder, _ := audit.NewBuilder(audit.BuilderConfig{})
			record, err := builder.Build(audit.RecordInput{Action: b.OperationID, OccurredAt: now.UTC(), Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "authentication_attempt", ID: b.AnonymousFlowID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "retention.class": "protected", "aggregate.type": "authentication_attempt", "aggregate.id": b.AnonymousFlowID, "aggregate.before_version": "0", "aggregate.after_version": "0"}})
			if err != nil {
				t.Fatal(err)
			}
			auditDigest, err := kernel.FeatureAuditBindingDigest(b, op, "authentication_attempt", record)
			if err != nil {
				t.Fatal(err)
			}
			phase.plan = kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}, SubjectType: "authentication_attempt", Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: auditDigest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"}, Capability: &child, MFACompletion: &completion}
			phase.plan, err = coordinator.PrepareFeaturePreparationPlan(command, phase.plan)
			if err != nil {
				t.Fatal("prepare native completion", err)
			}
			var beforeLast *string
			var beforeRowVersion string
			if err := pool.Raw().QueryRow(ctx, `SELECT last_step::text,row_version::text FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, string(s.TenantID), factorID).Scan(&beforeLast, &beforeRowVersion); err != nil {
				t.Fatal(err)
			}
			result, runErr := coordinator.ExecutePreparedFeature(ctx, command, phase.plan)
			var state int16
			var remaining, uses int32
			var last *string
			var rowVersion string
			if err := pool.Raw().QueryRow(ctx, `SELECT c.state,c.attempts_remaining,t.last_step::text,k.uses,t.row_version::text FROM identity_mfa.continuations c JOIN identity_mfa.totp_factors t ON t.tenant_id=c.tenant_id AND t.user_id=c.user_id JOIN public.capability_identity_one_use k ON k.tenant_id=c.tenant_id AND k.capability_id=c.continuation_id WHERE c.tenant_id=$1 AND c.continuation_id=$2 AND t.factor_id=$3`, string(s.TenantID), string(s.ID), factorID).Scan(&state, &remaining, &last, &uses, &rowVersion); err != nil {
				t.Fatal(err)
			}
			var devices int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE issuing_command_id=$1`, mustContinuationCommandBytes(string(id))).Scan(&devices); err != nil {
				t.Fatal(err)
			}
			testTrustedDeviceListGenuineIssue(t, ctx, pool, phase, mode == "commit")
			if mode == "late-denial" {
				if devices != 0 {
					t.Fatal("late denial retained device")
				}
				if _, _, err := phase.issued.Release(result); err == nil {
					t.Fatal("rollback released bearer")
				}
				if runErr == nil || phase.calls != 1 || phase.issued.state == nil || state != int16(mfa.Pending) || remaining != int32(s.AttemptsRemaining) || last != nil || !reflect.DeepEqual(last, beforeLast) || rowVersion != beforeRowVersion || uses != 0 {
					t.Fatal("late denial retained child or factor completion", runErr, phase.calls, phase.checkpoint)
				}
			} else {
				if devices != 1 {
					t.Fatal("native issuance did not retain one device")
				}
				if _, _, err := phase.issued.Release(identity.CommandResult{}); err == nil {
					t.Fatal("unknown commit released bearer")
				}
				if runErr != nil || result.Outcome != identity.CommitOutcomeCommitted || phase.calls != 1 || state != int16(mfa.Completed) || remaining != int32(s.AttemptsRemaining-1) || last == nil || uses != 1 {
					t.Fatal("native factor completion split transaction", runErr, phase.calls, phase.checkpoint)
				}
				replay, err := coordinator.ExecutePreparedFeature(ctx, command, phase.plan)
				if err != nil || !reflect.DeepEqual(replay, result) || phase.calls != 1 {
					t.Fatal("completion retry repeated factor use", err)
				}
				copyReceipt := phase.issued
				device, token, err := phase.issued.Release(result)
				if err != nil || device.Version != 1 || device.SubjectID != s.SubjectID {
					t.Fatal("known commit lost issuance custody", err)
				}
				if _, _, err := copyReceipt.Release(replay); err == nil {
					t.Fatal("receipt copy released twice")
				}
				if _, err := token.Reveal(); err != nil {
					t.Fatal("known original token not deliverable", err)
				}
				if _, err := token.Reveal(); err == nil {
					t.Fatal("token revealed twice")
				}
				t.Run("bounded-queries", func(t *testing.T) {
					measureTrustedDeviceIssueQueries(t, ctx, pool, phase)
				})
			}
			if _, _, _, err := RequireRecordedTOTPCompletion(ctx, kernel.Work{}, phase, command, phase.completed); err == nil {
				t.Fatal("returned handle retained authority")
			}
		})
	}
}
