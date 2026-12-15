package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// The storage-neutral owner is the deliberate unit boundary. Real session
// credential/CSRF validation and root proof, policy and receipt verification
// remain in use. This is not native PostgreSQL commit or password proof evidence.
type privacyRequestOutcomeHistory struct {
	intent                          identity.PrivacyExportRequestCommand
	receipt                         identity.CommandResult
	ambiguous, unavailable, aborted bool
	effects                         int
}

func (h *privacyRequestOutcomeHistory) Execute(_ context.Context, command identity.Command) (identity.CommandResult, error) {
	intent, ok := command.RequestPrivacyExport()
	if !ok || intent.Binding != h.intent.Binding {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	actual, err := identity.PrivacyExportIntentDigest(intent)
	want, _ := identity.PrivacyExportIntentDigest(h.intent)
	if err != nil || actual != want {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if h.aborted {
		return identity.CommandResult{Binding: h.intent.Binding, Outcome: identity.CommitOutcomeNotCommitted}, nil
	}
	if h.effects == 0 {
		h.effects++
	}
	if h.ambiguous {
		return identity.CommandResult{Binding: h.intent.Binding, Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{CommandID: h.intent.Binding.CommandID}
	}
	return h.receipt, nil
}

func (h *privacyRequestOutcomeHistory) RecoverPrivacyExport(_ context.Context, original identity.PrivacyExportRequestCommand) (identity.CommandResult, error) {
	actual, err := identity.PrivacyExportIntentDigest(original)
	want, _ := identity.PrivacyExportIntentDigest(h.intent)
	if err != nil || actual != want || h.effects != 1 || h.unavailable {
		return identity.CommandResult{Binding: h.intent.Binding, Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{CommandID: h.intent.Binding.CommandID}
	}
	return h.receipt, nil
}

func (*privacyRequestOutcomeHistory) Recover(context.Context, identity.RecoveryQuery) (identity.CommandResult, error) {
	return identity.CommandResult{}, identity.ForbiddenError{}
}

func privacyRequestOutcomeFixture(t *testing.T) (*PrivacyExportRequestPreparer, PrivacyExportPreparedRequest, capability.Proof, *privacyRequestOutcomeHistory, *issueTestClock, *bool) {
	t.Helper()
	owner, req, record := privacyExportRequestIntentFixture(t)
	spec, _ := record.Bindings()
	clock := &issueTestClock{now: spec.IssuedAt.Add(time.Second)}
	lookup, err := session.NewDigestKey(1, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	record, req.CSRF, owner.config.CSRF = csrfAdmissionFixture(t, record)
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	req.Source = session.GetRequest{TenantID: spec.TenantID, Credential: credential}
	owner.source, err = session.NewSessionService(lastMethodPrimary(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return session.SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	owner.config.Source.Validation.Clock, owner.config.Source.Validation.MaximumDuration = clock, time.Second
	intent, caller, err := owner.intent(req, privacyExportTestCommandID, record, kernel.PrivacyExportRequestState{IdentityVersion: 4, AuthorityVersion: 5, PrivacyEpoch: 6})
	if err != nil {
		t.Fatal(err)
	}
	prepared := PrivacyExportPreparedRequest{owner: owner, intent: intent, caller: caller, request: req, observed: spec}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{11})
	if err != nil {
		t.Fatal(err)
	}
	snapshotSpec := identity.PrivacyExportSnapshotSpecV1{ExportID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: intent.Binding.TenantID, SubjectID: intent.Binding.UserID,
		CommandID: intent.Binding.CommandID, IdentityVersion: intent.ExpectedIdentityVersion, PrivacyEpoch: intent.ExpectedPrivacyEpoch + 1, LifecycleSequence: 1, RequestedAtMicroseconds: clock.now.UnixMicro()}
	for _, projection := range intent.Projections {
		snapshotSpec.Cuts = append(snapshotSpec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: projection.ContributorID, ProjectionID: projection.ProjectionID, CheckpointPosition: 1})
	}
	snapshot, err := evidence.SealSnapshotV1(snapshotSpec)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := identity.PrivacyExportIntentDigest(intent)
	history := &privacyRequestOutcomeHistory{intent: intent, receipt: identity.CommandResult{Binding: intent.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "privacy-request-outcome",
		PrivacyExport: &identity.PrivacyExportRequestReceipt{Status: identity.PrivacyExportQueued, Snapshot: snapshot.Record(), ExpectedAuthorityVersion: intent.ExpectedAuthorityVersion,
			ExpectedPrivacyEpoch: intent.ExpectedPrivacyEpoch, MaximumBytes: intent.MaximumBytes, ArtifactTTL: intent.ArtifactTTL, IntentDigest: digest}}}
	signer, err := capability.NewHMACSHA256Signer("outcome-key", bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{12}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://identity.example.test"
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: issuer, ID: "outcome-key", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := capability.NewService(capability.ServiceConfig{Issuer: issuer, Signer: signer, Resolver: keys, Clock: func() time.Time { return clock.Now() }, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	proofPayload, err := identity.BuildPrivacyExportProofPayload(identity.PrivacyExportProofSpec{Command: intent, Issuer: issuer, Audience: "outcome-audience", ID: "outcome-original-proof", IssuedAt: clock.now.Truncate(time.Second), ExpiresAt: clock.now.Truncate(time.Second).Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := caps.Issue(t.Context(), proofPayload)
	if err != nil {
		t.Fatal(err)
	}
	allowed := true
	policy := issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, nil
	})
	owner.config.Service, err = identity.NewPrivacyExportService(history, caps, policy, func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: intent.Binding.PolicyID, PolicyVersion: 9, Reason: "owner"}, nil
	}, identity.PrivacyExportConfig{Query: identity.UserQueryConfig{Clock: clock, MaximumDuration: time.Second, PolicyID: intent.Binding.PolicyID, PolicyVersion: 9, RedactionReasons: []identity.PolicyReason{"owner"}, ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
		_, err := identity.ParseSubjectID(string(id))
		return err
	}}, ProofIssuer: issuer, ProofAudience: "outcome-audience", MaximumProofAge: time.Minute, EvidenceKeys: []identity.PrivacyExportEvidenceKey{evidence}})
	if err != nil {
		t.Fatal(err)
	}
	return owner, prepared, proof, history, clock, &allowed
}

func TestPrivacyExportRequestRetryPreservesOriginalHistoryAfterProofExpiry(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		name := "committed"
		if ambiguous {
			name = "ambiguous"
		}
		t.Run(name, func(t *testing.T) {
			owner, prepared, proof, history, clock, _ := privacyRequestOutcomeFixture(t)
			history.ambiguous = ambiguous
			first, err := owner.Request(t.Context(), prepared, proof)
			if ambiguous {
				if first.CommandID != prepared.intent.Binding.CommandID || first.CommitOutcome != identity.CommitOutcomeUnknown || err == nil {
					t.Fatal("first ambiguous outcome lost", err)
				}
			} else if err != nil || first.CommitOutcome != identity.CommitOutcomeCommitted || first.ExportID == "" {
				t.Fatal("first committed result unavailable", err)
			}
			clock.now = clock.now.Add(2 * time.Minute)
			repeated, err := owner.Request(t.Context(), prepared, proof)
			if err != nil || repeated.CommandID != prepared.intent.Binding.CommandID || repeated.CommitOutcome != identity.CommitOutcomeCommitted ||
				repeated.ExportID != history.receipt.PrivacyExport.Snapshot.ExportID || repeated.Status != identity.PrivacyExportQueued || history.effects != 1 {
				t.Fatalf("expired retry replaced original history: command_preserved=%v outcome=%v job_preserved=%v effects=%d err=%v", repeated.CommandID == prepared.intent.Binding.CommandID, repeated.CommitOutcome, repeated.ExportID == history.receipt.PrivacyExport.Snapshot.ExportID, history.effects, err)
			}
		})
	}
}

func TestPrivacyExportRequestDeniedRecoveryKeepsOriginalScopedUnknown(t *testing.T) {
	for _, replay := range []bool{false, true} {
		name := "original preparation"
		if replay {
			name = "recovery preparation"
		}
		t.Run(name, func(t *testing.T) {
			owner, prepared, proof, history, _, allowed := privacyRequestOutcomeFixture(t)
			if first, err := owner.Request(t.Context(), prepared, proof); err != nil || first.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("initial commit unavailable", err)
			}
			*allowed = false
			prepared.replay = replay
			denied, err := owner.Request(t.Context(), prepared, proof)
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) || denied.CommandID != prepared.intent.Binding.CommandID || denied.CommitOutcome != identity.CommitOutcomeUnknown || denied.ExportID != "" || denied.Status != "" || history.effects != 1 {
				t.Fatalf("policy refusal claimed rollback or lost scope: command_preserved=%v outcome=%v job_hidden=%v effects=%d err=%v", denied.CommandID == prepared.intent.Binding.CommandID, denied.CommitOutcome, denied.ExportID == "", history.effects, err)
			}
		})
	}
}

func TestPrivacyExportRequestUnavailableRecoveryNeverInventsRollback(t *testing.T) {
	owner, prepared, proof, history, clock, _ := privacyRequestOutcomeFixture(t)
	history.ambiguous = true
	if first, err := owner.Request(t.Context(), prepared, proof); err == nil || first.CommitOutcome != identity.CommitOutcomeUnknown {
		t.Fatal("initial ambiguous result unavailable", err)
	}
	history.unavailable = true
	clock.now = clock.now.Add(2 * time.Minute)
	got, err := owner.Request(t.Context(), prepared, proof)
	if err == nil || got.CommandID != prepared.intent.Binding.CommandID || got.CommitOutcome != identity.CommitOutcomeUnknown || got.ExportID != "" || got.Status != "" || history.effects != 1 {
		t.Fatalf("unavailable recovery invented rollback: command_preserved=%v outcome=%v effects=%d err=%v", got.CommandID == prepared.intent.Binding.CommandID, got.CommitOutcome, history.effects, err)
	}
}

func TestPrivacyExportRequestPreservesAcknowledgedOwnerRollback(t *testing.T) {
	owner, prepared, proof, history, _, _ := privacyRequestOutcomeFixture(t)
	history.aborted = true
	got, err := owner.Request(t.Context(), prepared, proof)
	var aborted identity.NotCommittedError
	if !errors.As(err, &aborted) || aborted.CommandID != prepared.intent.Binding.CommandID || got.CommandID != prepared.intent.Binding.CommandID ||
		got.CommitOutcome != identity.CommitOutcomeNotCommitted || got.ExportID != "" || got.Status != "" || history.effects != 0 {
		t.Fatalf("authoritative rollback was not retained: command_preserved=%v outcome=%v effects=%d err=%v", got.CommandID == prepared.intent.Binding.CommandID, got.CommitOutcome, history.effects, err)
	}
}
