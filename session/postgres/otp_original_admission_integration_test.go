//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// The registered test-only consumer always aborts after observing native owner
// fences. It neither creates a password nor stands in for fresh OTP/action proof.
type originalOTPAdmissionPhase struct {
	profile  OTPAdmissionConfig
	config   Config
	command  identity.Command
	caller   session.GetResult
	op       identity.FeatureOperation
	reached  bool
	observed error
}

func (*originalOTPAdmissionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session", Version: 1}
}
func (p *originalOTPAdmissionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}
func (p *originalOTPAdmissionPhase) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return session.ErrInvalidSessionCommand
	}
	return nil
}
func (p *originalOTPAdmissionPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.reached = true
	p.observed = p.require(ctx, w, c)
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}
func (*originalOTPAdmissionPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, identity.UnavailableError{}
}
func (p *originalOTPAdmissionPhase) require(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.caller.ValidateAt(time.Now().UTC()); err != nil {
		return err
	}
	f, ok := c.Feature()
	if !ok {
		return session.ErrInvalidSessionCommand
	}
	b, _, _, err := w.FeatureScope(p)
	if err != nil || b != f.Binding {
		return session.ErrInvalidSessionCommand
	}
	original, err := OriginalSessionFromFields(b.TenantID, b.UserID, f.Fields)
	if err != nil {
		return err
	}
	directory, identifier, policy, err := OriginalOTPSessionAdmission(p.profile, original, b)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err := w.RequireVerifiedIdentifier(ctx, p, identifier); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := RequireSession(ctx, w, p.config, original); err != nil {
		return err
	}
	return p.caller.ValidateAt(time.Now().UTC())
}

func testOriginalOTPWorkAdmission(t *testing.T, ctx context.Context, pool *database.Pool, config Config, profile OTPAdmissionConfig, caller session.GetResult, binding identity.CommandBinding, denied bool) {
	t.Helper()
	op := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.test.otp.source", SchemaID: "identity-test-otp-source", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	binding.CommandID, _ = identity.NewCommandID()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	fields, err := OriginalSessionFields(caller.Session)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	phase := &originalOTPAdmissionPhase{profile: profile, config: config, caller: caller, command: command, op: op}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, &revokeAudit{}, &revokeOutbox{}, phase})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	plan := oidcOwnerTestPlan(t, coordinator, registry, phase.Descriptor(), command, op.OperationID, "session.source_admitted.v1", 0)
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	_, _ = coordinator.ApplyFeature(ctx, w, command)
	_, _ = coordinator.Abort(w, identity.UnavailableError{})
	if !phase.reached || denied != (phase.observed != nil) {
		t.Fatal("original OTP source admission mismatch", denied, phase.reached, phase.observed)
	}
	if denied {
		_, forbidden := errors.AsType[identity.ForbiddenError](phase.observed)
		source, _ := caller.Session.Bindings()
		foreignSubject := binding.UserID != source.UserID && errors.Is(phase.observed, session.ErrInvalidSessionCommand)
		if !forbidden && !foreignSubject {
			t.Fatal("source denied for an unexpected failure instead of its original owner fence", phase.observed)
		}
	}
}

// Called only after the actual OTPSigninEffect committed the original session.
// Its existing OTP-phase seam is not proof of the complete Send/Signin journey.
func testNativeOriginalOTPAdmission(t *testing.T, ctx context.Context, pool *database.Pool, config Config, profile OTPAdmissionConfig, original session.Session, token session.Token, key session.DigestKey) {
	t.Helper()
	s, _ := original.Bindings()
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	c := OTPSessionServiceConfig{Repository: config, Profile: profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: config.MaximumDuration, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}}
	reader, err := NewOTPSessionService(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: s.TenantID, Credential: credential}
	read := func(t *testing.T, request session.GetRequest, authenticated bool) session.GetResult {
		t.Helper()
		got, err := reader.Get(ctx, request)
		if err != nil || got.Authenticated != authenticated {
			t.Fatal("opaque native OTP source disposition", authenticated, got.Authenticated, err)
		}
		return got
	}
	caller := read(t, request, true)
	before, expiry, _ := encodeRecord(original)
	observed, observedExpiry, _ := encodeRecord(caller.Session)
	if !bytes.Equal(before, observed) || expiry != observedExpiry {
		t.Fatal("opaque source reader substituted original authority or lifetime")
	}
	b := revokeBinding()
	b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
	testOriginalOTPWorkAdmission(t, ctx, pool, config, profile, caller, b, false)
	t.Run("same-tenant-other-subject", func(t *testing.T) {
		other := b
		other.UserID, other.ActorID = "different-retained-identity", "different-retained-identity"
		testOriginalOTPWorkAdmission(t, ctx, pool, config, profile, caller, other, true)
	})
	t.Run("wrong-tenant", func(t *testing.T) {
		other := request
		other.TenantID = "foreign"
		read(t, other, false)
	})
	t.Run("unselected-otp-profile", func(t *testing.T) {
		_, _, password := identifierSessionFixture(t)
		password.GlobalAuthorityID = profile.GlobalAuthorityID
		ordinary, err := NewSessionService(pool, SessionServiceConfig{Repository: config, Profile: password, Validation: c.Validation})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ordinary.Get(ctx, request)
		if err != nil || got.Authenticated {
			t.Fatal("legacy password reader admitted OTP", err)
		}
		testOriginalOTPWorkAdmission(t, ctx, pool, config, OTPAdmissionConfig{}, caller, b, true)
	})
	t.Run("expired-original", func(t *testing.T) {
		remember, _ := s.Remember.Bindings()
		c.Validation.Clock = issueTestClock{now: s.IssuedAt.Add(remember.AbsoluteTTL)}
		expired, err := NewOTPSessionService(pool, c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := expired.Get(ctx, request)
		if err != nil || got.Authenticated {
			t.Fatal("expired original admitted or lifetime renewed", err)
		}
	})
	for _, change := range []struct{ name, update, restore string }{
		{"global-epoch", `UPDATE identity.global_authorities SET version=2 WHERE authority_id='deployment-issue'`, `UPDATE identity.global_authorities SET version=1 WHERE authority_id='deployment-issue'`},
		{"tenant-epoch", `UPDATE identity.tenant_authorities SET version=2 WHERE tenant_id='otp-effect'`, `UPDATE identity.tenant_authorities SET version=1 WHERE tenant_id='otp-effect'`},
		{"user-epoch", `UPDATE identity.users SET authority_version=2 WHERE tenant_id='otp-effect' AND user_id='recipient'`, `UPDATE identity.users SET authority_version=1 WHERE tenant_id='otp-effect' AND user_id='recipient'`},
		{"identifier-epoch", `UPDATE identity.users SET identifier_version=2 WHERE tenant_id='otp-effect' AND user_id='recipient'`, `UPDATE identity.users SET identifier_version=1 WHERE tenant_id='otp-effect' AND user_id='recipient'`},
		{"credential-epoch-without-password", `UPDATE identity.users SET credential_version=2 WHERE tenant_id='otp-effect' AND user_id='recipient'`, `UPDATE identity.users SET credential_version=1 WHERE tenant_id='otp-effect' AND user_id='recipient'`},
		{"authorization", `UPDATE authorization_subject_authorities SET version=2 WHERE tenant_id='otp-effect'`, `UPDATE authorization_subject_authorities SET version=1 WHERE tenant_id='otp-effect'`},
		{"identifier-replaced", `UPDATE identity.identifiers SET version=2 WHERE tenant_id='otp-effect'`, `UPDATE identity.identifiers SET version=1 WHERE tenant_id='otp-effect'`},
		{"identifier-reassigned", `UPDATE identity.identifiers SET user_id='different-retained-identity' WHERE tenant_id='otp-effect'`, `UPDATE identity.identifiers SET user_id='recipient' WHERE tenant_id='otp-effect'`},
		{"identifier-reverified", `UPDATE identity.identifiers SET verification_version=2 WHERE tenant_id='otp-effect'`, `UPDATE identity.identifiers SET verification_version=1 WHERE tenant_id='otp-effect'`},
		{"identifier-withdrawn", `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL WHERE tenant_id='otp-effect'`, `UPDATE identity.identifiers SET verified=true,is_primary=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id='otp-effect'`},
		{"user-blocked", `UPDATE identity.users SET status='banned' WHERE tenant_id='otp-effect' AND user_id='recipient'`, `UPDATE identity.users SET status='active' WHERE tenant_id='otp-effect' AND user_id='recipient'`},
		{"family-epoch", `UPDATE session_store.families SET version=2 WHERE tenant_id='otp-effect'`, `UPDATE session_store.families SET version=1 WHERE tenant_id='otp-effect'`},
		{"session-revoked", `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id='otp-effect'`, `UPDATE session_store.sessions SET state='active' WHERE tenant_id='otp-effect'`},
		{"family-revoked", `UPDATE session_store.families SET state='revoked' WHERE tenant_id='otp-effect'`, `UPDATE session_store.families SET state='active' WHERE tenant_id='otp-effect'`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := pool.Raw().Exec(ctx, change.update); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := pool.Raw().Exec(ctx, change.restore); err != nil {
					t.Error(err)
				}
			}()
			read(t, request, false)
			// The earlier positive native reader result cannot conceal changes
			// between preparation and the protected invocation's primary locks.
			testOriginalOTPWorkAdmission(t, ctx, pool, config, profile, caller, b, true)
		})
	}
	read(t, request, true)
	native, _ := NewRepository(pool, config)
	stored, err := native.Get(ctx, s.TenantID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	after, afterExpiry, _ := encodeRecord(stored.Session)
	if !bytes.Equal(before, after) || expiry != afterExpiry {
		t.Fatal("source admission changed session, provenance or lifetime")
	}
	var credentials int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.credential_references WHERE tenant_id='otp-effect'`).Scan(&credentials); err != nil || credentials != 0 {
		t.Fatal("OTP source admission invented a password credential", err)
	}
}
