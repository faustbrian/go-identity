//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// testPasswordMFARevokeReferences drives the compact caller reference checks
// over the stored password MFA row. The row holds csrfPayload on entry and on
// return; plainPayload is the same session without CSRF state.
func testPasswordMFARevokeReferences(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, profile IdentifierAdmissionConfig, withCSRF session.Session, plainPayload, csrfPayload []byte) {
	t.Helper()
	r, err := NewRepository(pool, repository)
	if err != nil {
		t.Fatal(err)
	}
	r.revokeMFAPassword = &profile
	s, _ := withCSRF.Bindings()
	store := func(payload []byte) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, payload); err != nil {
			t.Fatal(err)
		}
	}
	defer store(csrfPayload)
	read := func(ctx context.Context, sql string, args ...any) (string, int, error) {
		rows, err := pool.Raw().Query(ctx, sql, args...)
		if err != nil {
			return "", 0, err
		}
		wires, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(wires) == 0 {
			return "", 0, err
		}
		return wires[0], len(wires), nil
	}
	// The target is a different session of the same user and audience.
	targetSpec := s
	targetSpec.SessionID = "password-mfa-revoke-target"
	target, err := session.NewSessionWithPasswordMFA(targetSpec, withCSRF.MFAAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	life, err := withCSRF.Lifetime(s.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	until := s.LastActivityAt.Add(time.Second)
	if until.After(life.ExpiresAt) {
		t.Fatal("fixture session lifetime is shorter than the test deadline")
	}
	op := session.RevokeOneOperation()
	binding := revokeBinding()
	binding.TenantID, binding.UserID, binding.ActorID, binding.ActorKind = s.TenantID, s.UserID, identity.ActorID(s.UserID), authorization.SubjectUser
	binding.OperationID, binding.SchemaID, binding.SchemaVersion, binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, targetSpec.SessionID
	digest := func(record session.Session) [32]byte {
		t.Helper()
		wire, _, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(wire)
	}
	reference := revokeCallerReference{sessionID: s.SessionID, version: s.Version, digest: digest(withCSRF)}
	resolve := func(b identity.CommandBinding, ref revokeCallerReference, until time.Time, csrf bool) (*revokeSource, error) {
		source := &revokeSource{until: until, csrf: csrf, reference: &ref}
		return source, r.resolveRevokeCallerReferenceFrom(ctx, read, b, target, source)
	}
	source, err := resolve(binding, reference, until, true)
	if err != nil {
		t.Fatal("exact compact caller reference was refused", err)
	}
	if got := digest(source.record); got != reference.digest {
		t.Fatal("resolved caller is not the referenced stored record")
	}
	foreign := binding
	foreign.UserID, foreign.ActorID = "password-mfa-revoke-foreign", "password-mfa-revoke-foreign"
	stale, changed := reference, reference
	stale.version++
	changed.digest[0] ^= 1
	for _, row := range []struct {
		name  string
		b     identity.CommandBinding
		ref   revokeCallerReference
		until time.Time
	}{
		{"digest mismatch", binding, changed, until},
		{"stale version", binding, stale, until},
		{"foreign user", foreign, reference, until},
		{"missing until", binding, reference, time.Time{}},
		{"until past the caller lifetime", binding, reference, life.ExpiresAt.Add(time.Second)},
	} {
		t.Run(row.name, func(t *testing.T) {
			if _, err := resolve(row.b, row.ref, row.until, true); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("compact caller reference was admitted", err)
			}
		})
	}
	t.Run("missing CSRF", func(t *testing.T) {
		store(plainPayload)
		plain := reference
		plainRecord, err := decodeRecord(plainPayload)
		if err != nil {
			t.Fatal(err)
		}
		plain.digest = digest(plainRecord)
		if _, err := resolve(binding, plain, until, true); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a caller without CSRF state satisfied a CSRF-required reference", err)
		}
		if _, err := resolve(binding, plain, until, false); err != nil {
			t.Fatal("the same caller was refused without the CSRF requirement", err)
		}
		store(csrfPayload)
	})
	t.Run("decoder refuses a reference to the target", func(t *testing.T) {
		projectionOf := func(fields ...identity.FeatureField) identity.Command {
			t.Helper()
			b := binding
			b.RecordID = s.SessionID
			command, err := session.NewRevokeOneCommand(b, withCSRF)
			if err != nil {
				t.Fatal(err)
			}
			mapped, err := MapCommand(command)
			if err != nil {
				t.Fatal(err)
			}
			projection, _ := mapped.Feature()
			projection.Fields = append(projection.Fields, fields...)
			result, err := identity.NewFeatureCommand(projection)
			if err != nil {
				t.Fatal(err)
			}
			return result
		}
		ref := func(id string) []identity.FeatureField {
			d := reference.digest
			return []identity.FeatureField{
				{Name: "caller.reference.session-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: id}},
				{Name: "caller.reference.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Version}},
				{Name: "caller.reference.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: d[:]}},
			}
		}
		deadline := identity.FeatureField{Name: "caller.valid-until", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: until.UTC().Format(storedTimeLayout)}}
		if _, source, err := nativeRevokeIntent(projectionOf(append(ref("password-mfa-revoke-other"), deadline)...)); err != nil || source == nil || source.reference == nil {
			t.Fatal("a reference to a different caller did not decode", err)
		}
		for name, fields := range map[string][]identity.FeatureField{
			"reference equal to target": append(ref(s.SessionID), deadline),
			"missing until":             ref("password-mfa-revoke-other"),
			"partial reference":         append(ref("password-mfa-revoke-other")[:2], deadline),
		} {
			if _, _, err := nativeRevokeIntent(projectionOf(fields...)); !errors.Is(err, session.ErrInvalidSessionCommand) {
				t.Fatal("decoder admitted a malformed compact reference", name, err)
			}
		}
	})
}

// testPasswordMFASetFactorFence proves a password MFA revoke-set caller is
// refused inside the native transaction after a factor-generation bump, and
// that the refusal leaves the caller's session untouched.
func testPasswordMFASetFactorFence(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, profile IdentifierAdmissionConfig, trusted clock.Clock, reader *session.SessionService, admitted session.GetResult, input session.GetRequest) {
	t.Helper()
	execution := IssueExecutorConfig{Repository: repository, Profile: IssueAdmissionConfig(profile), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}},
		Authorization: revokeQueryPolicy{}, Clock: trusted, PolicyID: revokeBinding().PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1}
	executor, err := NewRevokeSetExecutor(pool, RevokeSetExecutorConfig{Execution: execution, Sessions: reader, MFAPassword: &profile})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := admitted.Session.Bindings()
	b := revokeBinding()
	op := session.RevokeOtherOperation()
	b.TenantID, b.UserID, b.ActorID, b.RecordID, b.OperationID, b.SchemaID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID, op.OperationID, op.SchemaID
	b.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := session.NewRevokeOtherCommand(b, admitted.Session, 100)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareRevokeSet(admitted, command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(s.TenantID), string(s.UserID)); err != nil {
		t.Fatal(err)
	}
	result, executionErr := executor.ExecuteRevokeSet(ctx, request)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, string(s.TenantID), string(s.UserID)); err != nil {
		t.Fatal(err)
	}
	if executionErr == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted || result.RevokedCount != 0 {
		t.Fatal("a password MFA set caller with a bumped factor generation revoked sessions", executionErr)
	}
	var claims int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, mustCommandBytes(t, b.CommandID)).Scan(&claims); err != nil || claims != 1 {
		t.Fatal("the factor refusal did not come from the native transaction", executionErr, claims, err)
	}
	if current, err := reader.Get(ctx, input); err != nil || !current.Authenticated {
		t.Fatal("the refused set revocation changed the caller's session", err)
	}
}
