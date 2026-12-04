package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestAuditRetentionPolicyAdmissionPrecedesRequestHistory(t *testing.T) {
	for _, mode := range []string{"nil", "absent", "csrf-missing", "policy-denied", "denied", "cancelled", "expired", "backward", "policy-changed", "panic"} {
		t.Run(mode, func(t *testing.T) {
			_, original := mfaCompletionMappingProfile(t, false, true)
			actor, _ := original.Bindings()
			clock := &issueTestClock{now: actor.IssuedAt.Add(time.Second)}
			started := clock.now
			digestKey, err := session.NewDigestKey(1, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			token, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			actor.Lookup, err = token.Digest(digestKey, string(actor.TenantID))
			if err != nil {
				t.Fatal(err)
			}
			proof, err := session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
			csrfKey, err := session.NewCSRFKey(7, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			state, err := proof.Digest(csrfKey, session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version})
			if err != nil {
				t.Fatal(err)
			}
			record, err := session.NewSessionWithPasswordMFAAndCSRF(actor, original.MFAAuthentication(), state)
			if err != nil {
				t.Fatal(err)
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal(err)
			}
			reads, admissions := 0, 0
			originalUntil := started.Add(20*time.Second - time.Millisecond)
			primary, err := session.NewSessionService(lastMethodPrimary(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
				reads++
				return session.SessionObservation{Session: record, Current: actor.Authority, Active: mode != "absent", ReadStartedAt: started, ValidUntil: started.Add(20 * time.Second)}, nil
			}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: actor.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{digestKey}})
			if err != nil {
				t.Fatal(err)
			}
			var policyContext context.Context
			policyChanged := false
			policy := issueDecision(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
				policyContext = ctx
				request := dc.Request
				operation := kernel.AuditRetentionPolicyUpdateRegistration().Operation
				if request.Tenant != authorization.TenantID(actor.TenantID) || request.Subject.Kind != authorization.SubjectUser || request.Subject.ID != authorization.SubjectID(actor.UserID) ||
					request.Action != authorization.Action(operation.OperationID) || request.Resource.Type != auditRetentionPolicySubject || request.Resource.ID != auditRetentionPolicyRecord || dc.PolicyRevision != 9 {
					t.Fatal("admission lost exact deployment policy or original actor")
				}
				outcome := authorization.Allow
				if mode == "policy-denied" || policyChanged {
					outcome = authorization.Deny
				}
				return authorization.Decision{Outcome: outcome, Revision: 9}, nil
			})
			owner := &AuditRetentionPolicyAdministrator{source: primary, config: AuditRetentionPolicyAdministratorConfig{
				Source:      SessionServiceConfig{Validation: session.ServiceConfig{Clock: clock}},
				Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second},
				RequestKeys: kernel.RequestKeyConfig{Policy: kernel.CommandQueryPolicy{Authorization: policy, Clock: clock, PolicyVersion: 9}},
				CSRF:        csrfKey,
				Reasons:     []string{"retention_alignment"},
			}}
			req := AuditRetentionPolicyUpdateRequest{Source: session.GetRequest{TenantID: actor.TenantID, Credential: credential}, CSRF: proof,
				Proposal: auditpg.RetentionPolicyUpdate{ExpectedVersion: 1, Standard: 90 * 24 * time.Hour, Protected: 365 * 24 * time.Hour, Reason: "retention_alignment", EffectiveBoundary: started.UTC().Truncate(time.Microsecond)}}
			if mode == "csrf-missing" {
				req.CSRF = session.CSRFToken{}
			}
			requestDeadline := time.Now().Add(time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), requestDeadline)
			defer cancel()
			denied := errors.New("admission denied")
			admit := func(ctx context.Context, user identity.UserID) error {
				admissions++
				deadline, bounded := ctx.Deadline()
				if user != actor.UserID || reads != 1 || policyContext != ctx || !bounded || !deadline.Equal(requestDeadline) || ctx.Err() != nil {
					t.Fatal("callback lost verified actor, original bounded context or policy admission")
				}
				switch mode {
				case "denied":
					return denied
				case "cancelled":
					cancel()
				case "expired":
					clock.now = originalUntil
				case "backward":
					clock.now = started.Add(-time.Nanosecond)
				case "policy-changed":
					policyChanged = true
				case "panic":
					panic("private callback detail")
				}
				return nil
			}
			if mode == "nil" {
				admit = nil
			}
			out, err := owner.UpdateWithAdmission(ctx, req, admit)
			if err == nil || out.Outcome != identity.CommitOutcomeInvalid || out.Binding.CommandID != "" || reads > 1 || admissions > 1 {
				t.Fatal("failed admission returned a command outcome", err)
			}
			wantAdmission := mode != "nil" && mode != "absent" && mode != "csrf-missing" && mode != "policy-denied"
			if (admissions == 1) != wantAdmission {
				t.Fatal("callback ran before original authentication, CSRF or deployment policy")
			}
			var forbidden identity.ForbiddenError
			switch mode {
			case "nil":
				if !errors.Is(err, session.ErrInvalidInput) || reads != 0 {
					t.Fatal("typed nil callback started authentication", err)
				}
			case "denied":
				if !errors.Is(err, denied) {
					t.Fatal("callback denial was not preserved", err)
				}
			case "cancelled":
				if !errors.Is(err, context.Canceled) {
					t.Fatal("callback cancellation was ignored", err)
				}
			case "expired", "backward", "policy-changed":
				if !errors.As(err, &forbidden) {
					t.Fatal("callback renewed original authority", err)
				}
			case "panic":
				if !errors.Is(err, session.ErrUnavailable) {
					t.Fatal("callback panic escaped containment", err)
				}
			}
		})
	}
}
