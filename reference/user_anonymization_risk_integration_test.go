//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// TestReferencePostgresUserAnonymizationRisk admits a real cascade through the
// Reference owner and runs the always-composed identity/risk consumer: the
// target's expired evidence loses its sealed response, the consumer stays
// pending with a RetryAfter until the policy's velocity window has passed
// since admission, then acknowledges, and the owner records it.
func TestReferencePostgresUserAnonymizationRisk(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeRisk: true,
	}, true)
}

func proveReferenceRiskAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, c reference.StoreConfiguration) {
	t.Helper()
	riskSchema := referenceRiskSchema(c)
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal("risk anonymization fixture", err)
		}
	}
	// One expired inert evidence copy of the target, as a phone reset leaves.
	command, digest := bytes.Repeat([]byte{0x7a}, 16), bytes.Repeat([]byte{0x7b}, 32)
	exec(`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.risk.evaluate',$3,1,$4)`, command, string(scope.TenantID), digest, []byte{1})
	exec(`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.risk.evaluate')`, command, string(scope.TenantID))
	exec(`INSERT INTO `+riskSchema+`.issued_evidence(tenant_id,command_id,command_purpose,record_id,user_id,purpose,policy_version,key_version,binding_digest,intent_digest,proof_digest,evidence_digest,issued_at,expires_at,state,response_envelope)
 VALUES($1,$2,'identity.risk.evaluate','rei1_1_'||$3,$4,'phone-password-reset-complete',1,1,$5,$5,$5,$5,clock_timestamp()-interval '90 seconds',clock_timestamp()-interval '1 second','issued',$6)`,
		string(scope.TenantID), command, base64.RawURLEncoding.EncodeToString(digest), string(scope.UserID), digest, bytes.Repeat([]byte{0x7c}, 120))
	worker, err := features.UserAnonymizationRisk()
	if err != nil {
		t.Fatal("initialized Reference risk anonymization worker", err)
	}
	// The dedicated journey still holds the target; the settlement journeys
	// run this proof after the webauthn proof has released it. Assert the
	// journey's expected hold, release only the held case, never re-hold.
	var hold bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&hold); err != nil {
		t.Fatal("read the target's fixture hold", err)
	}
	settlement := t.Name() == referenceUserAnonymizationSettlementTest || t.Name() == referenceUserAnonymizationSettlementNeverComposedTest
	if settlement == hold {
		t.Fatal("the risk proof saw an unexpected hold for its journey", settlement, hold)
	}
	if hold {
		if got, err := worker.Contribute(ctx, scope); err != nil || !got.Held || got.Acknowledgement.Valid() {
			t.Fatal("a held target must not erase or acknowledge", err)
		}
	}
	if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the owner did not report the absent acknowledgement as pending", err)
	}
	if hold {
		exec(`UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	}
	waiting, err := worker.Contribute(ctx, scope)
	// Pending with RetryAfter is the normal answer, not an error, and the wait
	// is the graph's real configured window (an hour here), not a constant.
	if err != nil || waiting.State != riskpg.UserAnonymizePending || waiting.Held || waiting.RetryAfter <= 55*time.Minute || waiting.RetryAfter > time.Hour || waiting.Acknowledgement.Valid() {
		t.Fatal("the velocity window did not keep the consumer pending with a retry", waiting.State, waiting.RetryAfter, err)
	}
	var envelope []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT response_envelope FROM `+riskSchema+`.issued_evidence WHERE command_id=$1`, command).Scan(&envelope); err != nil || !bytes.Equal(envelope, make([]byte, 100)) {
		t.Fatal("expired evidence kept its sealed response", err)
	}
	// Stand in for the hour-long wait, anchored to the database clock: put
	// this disposable cascade's admission just past the graph's velocity
	// window, and one consumer-namespace attempt just before it, both inside
	// the durable prune age, which only exceeds that window by the stamp
	// lead. The offsets come from those constants, so changing either one
	// cannot silently prune the attempt, and both updates run right before
	// Contribute so journey length cannot spend the margin.
	window := riskpg.MaximumUserAnonymizeVelocityWindow
	gap := riskpg.DurableCounterPruneAge - window
	if gap != identity.MaximumStampLead || waiting.RetryAfter > window {
		t.Fatal("the durable prune age no longer exceeds the velocity window by the stamp lead", riskpg.DurableCounterPruneAge, window, waiting.RetryAfter)
	}
	step := gap / 10
	admittedAt := (window + step).Microseconds()
	attemptBefore := step.Microseconds()
	// One durable counter attempt recorded just before admission keeps the
	// consumer pending until the durable prune retires it.
	// The consumer counts only its own durable store's namespace, so age one
	// attempt there, read from the graph's durable admission configuration.
	if c.DurableAdmission == nil {
		t.Fatal("the risk journey needs the graph's durable admission store")
	}
	namespace := c.DurableAdmission.Namespace
	exec(`UPDATE identity.user_anonymize_cascades SET requested_at=clock_timestamp()-$3::bigint*interval '1 microsecond' WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, string(scope.TenantID), string(scope.CascadeID), admittedAt)
	var aged int
	if err := f.pool.Raw().QueryRow(ctx, `WITH one AS (SELECT namespace,tenant_id,attempt_digest FROM `+riskSchema+`.durable_counter_attempts WHERE tenant_id=$1 AND namespace=$3 ORDER BY attempt_digest LIMIT 1),
 aged AS (UPDATE `+riskSchema+`.durable_counter_attempts a SET recorded_at=(SELECT c.requested_at-$4::bigint*interval '1 microsecond' FROM identity.user_anonymize_cascades c WHERE c.tenant_id=$1 AND c.cascade_id=$2 AND c.generation=1)
 FROM one WHERE (a.namespace,a.tenant_id,a.attempt_digest)=(one.namespace,one.tenant_id,one.attempt_digest) RETURNING 1)
 SELECT count(*) FROM aged`, string(scope.TenantID), string(scope.CascadeID), namespace, attemptBefore).Scan(&aged); err != nil || aged != 1 {
		t.Fatal("the consumer's durable namespace holds no attempt to age to before admission", namespace, aged, err)
	}
	held, err := worker.Contribute(ctx, scope)
	if err != nil || held.State != riskpg.UserAnonymizePending || held.Held || held.RetryAfter < 30*time.Second || held.Acknowledgement.Valid() {
		rows, queryErr := f.pool.Raw().Query(ctx, `SELECT namespace,count(*) FROM `+riskSchema+`.durable_counter_attempts WHERE tenant_id=$1 GROUP BY namespace ORDER BY namespace`, string(scope.TenantID))
		if queryErr == nil {
			for rows.Next() {
				var namespace string
				var n int
				if rows.Scan(&namespace, &n) == nil {
					t.Logf("durable attempts: namespace=%s count=%d", namespace, n)
				}
			}
			rows.Close()
		}
		t.Fatal("a durable attempt from before admission did not keep the consumer pending", namespace, held.State, held.RetryAfter, err)
	}
	exec(`UPDATE `+riskSchema+`.durable_counter_attempts SET recorded_at=recorded_at-interval '3 hours' WHERE tenant_id=$1 AND recorded_at<(SELECT requested_at FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1)`, string(scope.TenantID), string(scope.CascadeID))
	done, err := worker.Contribute(ctx, scope)
	record := done.Acknowledgement.Record()
	if err != nil || done.State != riskpg.UserAnonymizeApplied || record.ConsumerID != "identity/risk" || record.CheckpointVersion != 2 || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the worker did not acknowledge after the window", done.State, err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	t.Logf("identity/risk tombstoned the target's evidence, waited out the velocity window and was applied to the owner for cascade %s", scope.CascadeID)
}

// referenceRiskSchema is the graph's risk schema under either admission store.
func referenceRiskSchema(c reference.StoreConfiguration) string {
	if c.DurableAdmission != nil {
		return c.DurableAdmission.Schema
	}
	return c.Velocity.Schema
}
