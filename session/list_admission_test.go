package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestSessionListAdmissionRequiresCurrentOriginalOwnerBeforeOneBoundedPage(t *testing.T) {
	for _, mode := range []string{"allow", "primary absent", "policy deny", "policy revision", "policy error", "policy expires", "admission denied", "admission cancels", "admission expires"} {
		t.Run(mode, func(t *testing.T) {
			primary, input, clock, observed, config, _ := validationFixture(t)
			actor, err := observed.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			observed.ValidUntil = clock.now.Add(2 * time.Second)
			originalUntil := observed.ValidUntil.Add(-config.ClockUncertainty)
			if mode == "primary absent" {
				observed.Active = false
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			policyAllowed, admitted := false, false
			policy := listPolicy(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
				r := dc.Request
				if r.Subject.ID != authorization.SubjectID(actor.UserID) || r.Subject.Kind != authorization.SubjectUser || r.Tenant != authorization.TenantID(actor.TenantID) || r.Action != "identity.session.list" || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(actor.UserID) || dc.PolicyRevision != 1 || dc.CorrelationID != "self-list-admission" {
					t.Fatal("self-list policy lost the primary-authenticated owner or selected policy")
				}
				switch mode {
				case "policy deny":
					return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
				case "policy revision":
					return authorization.Decision{Outcome: authorization.Allow, Revision: 2}, nil
				case "policy error":
					return authorization.Decision{}, errors.New("policy unavailable")
				case "policy expires":
					clock.now = originalUntil
				}
				policyAllowed = true
				return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
			})
			reads := 0
			pages := sessionPageReader(func(pageCtx context.Context, q session.SessionPageQuery) (session.SessionPage, error) {
				reads++
				if !admitted || pageCtx.Err() != nil || q.TenantID != actor.TenantID || q.UserID != actor.UserID || q.Audience != actor.Audience || q.Limit != 1 || q.AfterSessionID != "" {
					t.Fatal("page escaped admission or the exact bounded original-owner scope")
				}
				return session.SessionPage{Entries: []session.SessionListEntry{{Session: observed.Session, Label: "this browser"}}, HasMore: true}, nil
			})
			service, err := session.NewListService(primary, pages, session.ListConfig{Authorization: policy, PolicyRevision: 1, MaximumDuration: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			admissionDenied := errors.New("self-list admission denied")
			admit := func(admitCtx context.Context, user identity.UserID) error {
				deadline, bounded := admitCtx.Deadline()
				if !policyAllowed || user != actor.UserID || !bounded || admitCtx.Err() != nil || time.Until(deadline) > originalUntil.Sub(clock.now) {
					t.Fatal("admission lacked current self-list permission, verified owner or original validity bound")
				}
				admitted = true
				switch mode {
				case "admission denied":
					return admissionDenied
				case "admission cancels":
					cancel()
				case "admission expires":
					clock.now = originalUntil
					observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
				}
				return nil
			}
			out, err := service.ListWithAdmission(ctx, session.ListRequest{TenantID: input.TenantID, Credential: input.Credential, CorrelationID: "self-list-admission", Limit: 1}, admit)
			if mode == "allow" {
				if err != nil || !admitted || reads != 1 || len(out.Sessions) != 1 || out.Sessions[0].SessionID != actor.SessionID || out.Sessions[0].Label != "this browser" || !out.Sessions[0].Current || out.Sessions[0].Inactive || out.NextCursor == "" || !out.AdmissionExpiresAt.Equal(originalUntil) {
					t.Fatal("successful admission did not expose exactly one safe owner page and continuation", err, reads)
				}
				return
			}
			if err == nil || reads != 0 || out.Sessions != nil || out.NextCursor != "" || !out.AdmissionExpiresAt.IsZero() {
				t.Fatal("failed admission read or disclosed inventory", err, reads)
			}
			var forbidden identity.ForbiddenError
			var cancelled identity.CancelledError
			switch mode {
			case "primary absent", "policy expires", "admission expires":
				if !errors.Is(err, session.ErrUnauthenticated) {
					t.Fatal("expired or absent original authority was not denied", err)
				}
			case "policy deny", "policy revision":
				if !errors.As(err, &forbidden) {
					t.Fatal("current self-list policy was not enforced", err)
				}
			case "policy error":
				if !errors.Is(err, session.ErrUnavailable) {
					t.Fatal("policy failure was not unavailable", err)
				}
			case "admission denied":
				if !errors.Is(err, admissionDenied) {
					t.Fatal("admission error was not preserved", err)
				}
			case "admission cancels":
				if !errors.As(err, &cancelled) {
					t.Fatal("cancelled admission was not cancelled", err)
				}
			}
			if admitted != (mode == "admission denied" || mode == "admission cancels" || mode == "admission expires") {
				t.Fatal("admission ran before current authenticated policy approval")
			}
		})
	}
}
