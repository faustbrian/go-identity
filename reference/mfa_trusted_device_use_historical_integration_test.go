//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestReferencePasswordTrustedDeviceUseHistoricalRotationPostgres(t *testing.T) {
	historical := &referenceTrustedDeviceUseHistoricalFixture{}
	fixture := &referenceTrustedDeviceUseFixture{historical: historical}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceUse:          fixture,
	}, true)
	if !fixture.completed || !historical.completed {
		t.Fatal("retained original device did not exercise the historical rotation witness")
	}
}

type referenceTrustedDeviceUseHistoricalFixture struct{ completed bool }

func (p *referenceTrustedDeviceUseHistoricalFixture) prove(t *testing.T, ctx context.Context, stores liveStores, features reference.FeatureSet, client *http.Client, base, origin string, factor mfa.FactorID, _ []byte, fixture *referenceTrustedDeviceUseFixture) {
	t.Helper()
	fixture.mu.Lock()
	predecessor := fixture.device
	fixture.mu.Unlock()
	if predecessor == (session.Token{}) || fixture.revoke || fixture.fault != nil {
		t.Fatal("historical fixture requires genuine delivered custody under the issuance-only predecessor")
	}
	owner, err := features.PasswordTrustedDeviceUse()
	if fixture.phone {
		owner, err = features.PhoneTrustedDeviceUse()
	}
	if err != nil {
		t.Fatal("selected native trusted-device owner unavailable", err)
	}
	original := retainReferenceHistoricalDevice(t, ctx, stores)
	unrelated := referenceHistoricalSessionCustody(t, ctx, stores)
	primary := func(device session.Token) reference.MFATrustedDeviceUseRequest {
		if fixture.phone {
			return referencePhoneDeviceUsePrimary(t, ctx, stores, features, origin, device)
		}
		return referenceDeviceUsePasswordPrimary(t, ctx, client, base, origin, device)
	}

	requests := [2]reference.MFATrustedDeviceUseRequest{
		primary(predecessor),
		primary(predecessor),
	}
	held := primary(predecessor)
	before := [2]referenceDeviceUseSnapshot{
		referenceDeviceUseState(t, ctx, stores, requests[0].ContinuationID, factor),
		referenceDeviceUseState(t, ctx, stores, requests[1].ContinuationID, factor),
	}
	heldBefore := referenceDeviceUseState(t, ctx, stores, held.ContinuationID, factor)

	var results [2]reference.MFATrustedDeviceUseResult
	var failures [2]error
	start := make(chan struct{})
	var calls sync.WaitGroup
	for i := range requests {
		calls.Go(func() {
			select {
			case <-start:
				results[i], failures[i] = owner.TrustedDeviceUse(ctx, requests[i])
			case <-ctx.Done():
				failures[i] = ctx.Err()
			}
		})
	}
	close(start)
	calls.Wait()

	winner := -1
	for i, result := range results {
		if failures[i] == nil && result.Outcome == identity.CommitOutcomeCommitted {
			if winner != -1 {
				t.Fatal("concurrent uses of one retained predecessor minted multiple completions")
			}
			winner = i
			continue
		}
		if failures[i] == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("predecessor contender had an ambiguous rather than denied outcome")
		}
		requireReferenceDeviceUseRedacted(t, result)
	}
	if winner == -1 {
		t.Fatal("authentic retained predecessor did not complete either native request")
	}
	loser := 1 - winner
	requireReferenceDeviceUseSession(t, ctx, features, requests[winner], results[winner], failures[winner])
	requireReferenceHistoricalDeviceUseEffects(t, ctx, stores, requests[winner], factor, before[winner], 1)
	loserAfter := referenceDeviceUseState(t, ctx, stores, requests[loser].ContinuationID, factor)
	if loserAfter.completed || loserAfter.uses != before[loser].uses || loserAfter.factor != before[loser].factor {
		t.Fatal("denied concurrent predecessor consumed another original child or advanced fresh-factor history")
	}
	requireReferenceHistoricalPendingChild(t, ctx, stores, held, factor, heldBefore)
	original.requireClaimed(t, ctx, stores)
	unrelated.requireUnchanged(t, ctx, stores)

	successor, expiry, err := results[winner].TrustedDevice.Bindings()
	if err != nil || successor == (session.Token{}) || successor == predecessor || !expiry.Equal(original.expiry) {
		t.Fatal("committed rotation did not deliver an independent successor with unchanged absolute expiry")
	}
	requireReferenceHistoricalSuccessor(t, ctx, stores, requests[winner], results[winner], original)
	rotatedRows := referenceDeviceUseDeviceState(t, ctx, stores)

	replayed, replayErr := owner.TrustedDeviceUse(ctx, requests[winner])
	if replayErr != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Session.Replayed {
		t.Fatal("rotating command retry lost its original committed outcome", replayErr)
	}
	requireReferenceDeviceUseRedacted(t, replayed)
	recovered, recoveryErr := owner.RecoverTrustedDeviceUse(ctx, referenceDeviceUseRecovery(requests[winner]), requests[winner].Caller)
	if recoveryErr != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Session.Replayed {
		t.Fatal("rotating command recovery lost its original committed outcome", recoveryErr)
	}
	requireReferenceDeviceUseRedacted(t, recovered)
	if referenceDeviceUseDeviceState(t, ctx, stores) != rotatedRows {
		t.Fatal("retry or recovery changed immutable predecessor/successor custody")
	}

	stale := primary(predecessor)
	staleBefore := referenceDeviceUseState(t, ctx, stores, stale.ContinuationID, factor)
	denied, denyErr := owner.TrustedDeviceUse(ctx, stale)
	if denyErr == nil || denied.Outcome == identity.CommitOutcomeCommitted || referenceDeviceUseState(t, ctx, stores, stale.ContinuationID, factor) != staleBefore || referenceDeviceUseDeviceState(t, ctx, stores) != rotatedRows {
		t.Fatal("claimed predecessor remained usable or changed a fresh original browser's custody")
	}
	requireReferenceDeviceUseRedacted(t, denied)

	// This independent browser and signed password child existed before the
	// race. Only its remembered credential changes after authentic delivery.
	held.DeviceToken = successor
	heldBefore = referenceDeviceUseState(t, ctx, stores, held.ContinuationID, factor)
	young, youngErr := owner.TrustedDeviceUse(ctx, held)
	requireReferenceDeviceUseSession(t, ctx, features, held, young, youngErr)
	requireReferenceHistoricalDeviceUseEffects(t, ctx, stores, held, factor, heldBefore, 0)
	if young.TrustedDevice != (mfa.TrustedDeviceCredential{}) || referenceDeviceUseDeviceState(t, ctx, stores) != rotatedRows {
		t.Fatal("authentic young successor rotated again or renewed retained expiry")
	}
	original.requireClaimed(t, ctx, stores)
	unrelated.requireUnchanged(t, ctx, stores)
	p.completed = true
}

type referenceHistoricalDevice struct {
	id       string
	issued   time.Time
	expiry   time.Time
	identity [32]byte
}

func retainReferenceHistoricalDevice(t *testing.T, ctx context.Context, stores liveStores) referenceHistoricalDevice {
	t.Helper()
	var guarded bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='identity_mfa.trusted_devices'::regclass AND tgname='mfa_trusted_device_identity_immutable' AND NOT tgisinternal)`).Scan(&guarded); err != nil || guarded {
		t.Fatal("historical fixture must precede the native immutable-identity migration", err)
	}
	// The disposable issuance-only predecessor provides the historical fixture
	// seam. Preserve the genuine token, digest, signed password primary and all
	// account/factor/session bindings; install the immutable guard before use.
	var original referenceHistoricalDevice
	var originals int
	err := stores.pool.Raw().QueryRow(ctx, `SELECT count(*),min(device_id) FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND state='active'`, otpTenant).Scan(&originals, &original.id)
	if err != nil || originals != 1 {
		t.Fatal("historical fixture requires exactly one genuinely issued predecessor", err)
	}
	err = stores.pool.Raw().QueryRow(ctx, `UPDATE identity_mfa.trusted_devices SET issued_at=issued_at-interval '25 hours',expires_at=expires_at-interval '25 hours' WHERE tenant_id=$1 AND device_id=$2 AND state='active' RETURNING issued_at,expires_at`, otpTenant, original.id).Scan(&original.issued, &original.expiry)
	if err != nil {
		t.Fatal("retain exact genuine device under the historical predecessor schema", err)
	}
	var due bool
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT issued_at<=clock_timestamp()-interval '24 hours' AND expires_at>clock_timestamp() AND expires_at-issued_at=interval '720 hours' FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND device_id=$2`, otpTenant, original.id).Scan(&due); err != nil || !due {
		t.Fatal("retained authentic credential was not older than 24 hours and still within its original 30-day lifetime", err)
	}
	original.identity = referenceHistoricalDeviceIdentity(t, ctx, stores, original.id)
	history, err := (mfapg.TrustedDeviceRevokeStorageMigrationSource{
		Base:    mfapg.TrustedDeviceIssueMigrationSource{Version: 1},
		Version: 2, ValidationVersion: 3, ActiveIndexVersion: 4, TombstoneIndexVersion: 5,
	}).Load(ctx)
	if err != nil {
		t.Fatal("load native historical-device immutable guard", err)
	}
	for _, step := range history[1:] {
		if step.TransactionMode() == migrations.TransactionModeNone {
			if _, err := stores.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native retained-device concurrent index", err)
			}
			continue
		}
		tx, err := stores.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native historical-device migration", err)
		}
		_, applyErr := tx.Exec(ctx, step.UpSQL())
		if applyErr != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install native historical-device immutable guard", applyErr)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit native historical-device immutable guard", err)
		}
	}
	if err := stores.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='identity_mfa.trusted_devices'::regclass AND tgname='mfa_trusted_device_identity_immutable' AND NOT tgisinternal AND tgenabled='O')`).Scan(&guarded); err != nil || !guarded || referenceHistoricalDeviceIdentity(t, ctx, stores, original.id) != original.identity {
		t.Fatal("native immutable guard was absent or changed the retained issuance identity", err)
	}
	return original
}

func referenceHistoricalDeviceIdentity(t *testing.T, ctx context.Context, stores liveStores, id string) [32]byte {
	t.Helper()
	var wire string
	err := stores.pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(d)-ARRAY['state','version','revoked_command_id','revoked_purpose','revoked_at','revocation_authority_version'])::text FROM identity_mfa.trusted_devices d WHERE tenant_id=$1 AND device_id=$2`, otpTenant, id).Scan(&wire)
	if err != nil {
		t.Fatal("observe immutable retained-device issuance identity", err)
	}
	return sha256.Sum256([]byte(wire))
}

func (d referenceHistoricalDevice) requireClaimed(t *testing.T, ctx context.Context, stores liveStores) {
	t.Helper()
	var claimed bool
	err := stores.pool.Raw().QueryRow(ctx, `SELECT state='revoked' AND version=2 AND issued_at=$3 AND expires_at=$4 FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND device_id=$2`, otpTenant, d.id, d.issued, d.expiry).Scan(&claimed)
	if err != nil || !claimed || referenceHistoricalDeviceIdentity(t, ctx, stores, d.id) != d.identity {
		t.Fatal("rotation did not claim exactly the original predecessor while preserving its immutable identity", err)
	}
}

func requireReferenceHistoricalSuccessor(t *testing.T, ctx context.Context, stores liveStores, request reference.MFATrustedDeviceUseRequest, result reference.MFATrustedDeviceUseResult, original referenceHistoricalDevice) {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := result.Session.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var authentic bool
	err = stores.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(d.device_id<>$3 AND d.digest<>(SELECT digest FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND device_id=$3) AND d.state='active' AND d.version=1 AND d.expires_at=$4 AND d.issued_at>=clock_timestamp()-interval '1 hour' AND d.session_id=$5 AND d.session_version=s.version AND d.family_id=s.family_id AND d.session_digest=s.digest AND d.session_authority=s.record->'Authority' AND d.continuation_id=$6 AND d.continuation_scope_digest=c.scope_digest AND d.continuation_version+1=c.version AND d.factor_id=p.factor_id AND d.enrollment_version=p.enrollment_version AND d.factor_authority_version=a.version AND d.issuing_purpose='identity.mfa.trusted-device-use')
FROM identity_mfa.trusted_devices d
JOIN session_store.sessions s ON s.tenant_id=d.tenant_id AND s.session_id=d.session_id
JOIN identity_mfa.continuations c ON c.tenant_id=d.tenant_id AND c.continuation_id=d.continuation_id
JOIN identity_mfa.totp_factors p ON p.tenant_id=d.tenant_id AND p.factor_id=d.factor_id
JOIN identity_mfa.factor_authorities a ON a.tenant_id=d.tenant_id AND a.user_id=d.user_id
WHERE d.tenant_id=$1 AND d.issuing_command_id=$2`, otpTenant, command, original.id, original.expiry, bound.SessionID, string(request.ContinuationID)).Scan(&authentic)
	if err != nil || !authentic {
		t.Fatal("successor lost exact committed replacement session, original child, factor or retained expiry", err)
	}
}

func requireReferenceHistoricalDeviceUseEffects(t *testing.T, ctx context.Context, stores liveStores, request reference.MFATrustedDeviceUseRequest, factor mfa.FactorID, before referenceDeviceUseSnapshot, addedDevices int) {
	t.Helper()
	after := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	if after.sessions != before.sessions+1 || after.devices != before.devices+addedDevices || after.uses != 1 || !after.completed || after.factor != before.factor {
		t.Fatal("native rotation lost atomic session, device, original child or historical factor effects")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var issuances, charges, audits, events int
	err = stores.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.mfa.trusted-device-use'),(SELECT count(*) FROM risk_store.counter_charges WHERE tenant_id=$1 AND command_id=$2 AND operation='identity.mfa.trusted-device-use' AND allowed),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$2)`, otpTenant, command).Scan(&issuances, &charges, &audits, &events)
	if err != nil || issuances != 1 || charges != 1 || audits != 1 || events != 1 {
		t.Fatal("native rotation did not commit exactly one issuance, risk charge, audit and lifecycle effect", err)
	}
}

func requireReferenceHistoricalPendingChild(t *testing.T, ctx context.Context, stores liveStores, request reference.MFATrustedDeviceUseRequest, factor mfa.FactorID, before referenceDeviceUseSnapshot) {
	t.Helper()
	after := referenceDeviceUseState(t, ctx, stores, request.ContinuationID, factor)
	if after.completed || after.uses != before.uses || after.factor != before.factor {
		t.Fatal("another browser's rotation displaced an unrelated original password child")
	}
}

type referenceHistoricalCustody struct {
	sessions []string
	families []string
	digest   [32]byte
}

func referenceHistoricalSessionCustody(t *testing.T, ctx context.Context, stores liveStores) referenceHistoricalCustody {
	t.Helper()
	var out referenceHistoricalCustody
	err := stores.pool.Raw().QueryRow(ctx, `SELECT ARRAY(SELECT session_id FROM session_store.sessions WHERE tenant_id=$1 ORDER BY session_id),ARRAY(SELECT family_id FROM session_store.families WHERE tenant_id=$1 ORDER BY family_id)`, otpTenant).Scan(&out.sessions, &out.families)
	if err != nil || len(out.sessions) == 0 || len(out.families) == 0 {
		t.Fatal("genuine unrelated session/family custody unavailable", err)
	}
	out.digest = out.observe(t, ctx, stores)
	return out
}

func (c referenceHistoricalCustody) observe(t *testing.T, ctx context.Context, stores liveStores) [32]byte {
	t.Helper()
	var wire string
	err := stores.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.session_id) FROM session_store.sessions s WHERE tenant_id=$1 AND session_id=ANY($2::text[])),'families',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.family_id) FROM session_store.families f WHERE tenant_id=$1 AND family_id=ANY($3::text[])))::text`, otpTenant, c.sessions, c.families).Scan(&wire)
	if err != nil {
		t.Fatal("observe retained unrelated session/family custody", err)
	}
	return sha256.Sum256([]byte(wire))
}

func (c referenceHistoricalCustody) requireUnchanged(t *testing.T, ctx context.Context, stores liveStores) {
	t.Helper()
	if c.observe(t, ctx, stores) != c.digest {
		t.Fatal("trusted-device rotation displaced unrelated existing session/family custody")
	}
}
