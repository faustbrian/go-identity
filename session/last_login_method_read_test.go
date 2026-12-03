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

type lastMethodStore func(context.Context, identity.TenantID, identity.UserID, string, string) (session.LastLoginMethodObservation, bool, error)

func (s lastMethodStore) ReadLastLoginMethod(ctx context.Context, tenant identity.TenantID, user identity.UserID, namespace, notice string) (session.LastLoginMethodObservation, bool, error) {
	return s(ctx, tenant, user, namespace, notice)
}

func TestLastLoginMethodReadAuthorizesTheOriginalUser(t *testing.T) {
	for _, mode := range []string{"observed", "no-consent", "no-observation", "foreign-tenant", "policy-denied", "policy-changed", "storage-expired", "storage-cancelled", "other-notice"} {
		t.Run(mode, func(t *testing.T) {
			primary, input, clock, observed, config, _ := validationFixture(t)
			actor, err := observed.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := durableLastLoginConfig()
			policy, err := session.NewLastLoginMethodPolicy(cfg)
			if err != nil {
				t.Fatal(err)
			}
			originalUntil := observed.ValidUntil.Add(-config.ClockUncertainty)
			original, err := policy.Observe("oidc:custom", clock.now.Add(-time.Hour+time.Second))
			if err != nil {
				t.Fatal(err)
			}
			var authCalls, storeCalls int
			authorize := listPolicy(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
				authCalls++
				r := dc.Request
				if r.Tenant != authorization.TenantID(actor.TenantID) || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(actor.UserID) || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(actor.UserID) || r.Action != session.LastLoginMethodReadAction || dc.PolicyRevision != 9 || dc.CorrelationID != "last-login-read" {
					t.Fatal("read lost exact authenticated identity or current policy")
				}
				if mode == "policy-denied" {
					return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
				}
				if mode == "policy-changed" {
					return authorization.Decision{Outcome: authorization.Allow, Revision: 10}, nil
				}
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			})
			store := lastMethodStore(func(readCtx context.Context, tenant identity.TenantID, user identity.UserID, namespace, notice string) (session.LastLoginMethodObservation, bool, error) {
				storeCalls++
				deadline, bounded := readCtx.Deadline()
				if authCalls != 1 || readCtx.Err() != nil || !bounded || time.Until(deadline) > 2*time.Second || tenant != actor.TenantID || user != actor.UserID || namespace != cfg.Namespace || notice != cfg.NoticeVersion {
					t.Fatal("storage access escaped exact scoped policy and bounded admission")
				}
				switch mode {
				case "no-consent":
					return session.LastLoginMethodObservation{}, false, nil
				case "no-observation":
					return session.LastLoginMethodObservation{}, true, nil
				case "storage-expired":
					clock.now = originalUntil
				case "storage-cancelled":
					cancel()
				case "other-notice":
					original.NoticeVersion = "foreign"
				}
				return original, true, nil
			})
			reader, err := session.NewLastLoginMethodReader(primary, store, session.LastLoginMethodReadConfig{Policy: policy, Authorization: authorize, PolicyRevision: 9, MaximumDuration: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "foreign-tenant" {
				input.TenantID = "other"
			}
			result, err := reader.Read(ctx, session.LastLoginMethodReadRequest{TenantID: input.TenantID, Credential: input.Credential, CorrelationID: "last-login-read"})
			switch mode {
			case "observed":
				if err != nil || storeCalls != 1 || !result.Consented || !result.Resolution.Matches("oidc:custom") || !result.ValidUntil.Equal(original.ExpiresAt) {
					t.Fatal("authorized exact-owner read lost the original method or earlier expiry", err)
				}
			case "no-consent", "no-observation":
				if err != nil || storeCalls != 1 || result.Consented != (mode == "no-observation") || result.Resolution.Method != "password" || result.Resolution.Matches("password") || !result.ValidUntil.Equal(originalUntil) {
					t.Fatal("missing consent or observation became a recorded success", err)
				}
			default:
				wantStore := mode == "storage-expired" || mode == "storage-cancelled" || mode == "other-notice"
				if err == nil || result != (session.LastLoginMethodReadResult{}) || (storeCalls != 0) != wantStore {
					t.Fatal("denied lookup leaked consent or observation", err, storeCalls)
				}
				if mode == "storage-expired" && !errors.Is(err, session.ErrUnauthenticated) {
					t.Fatal("expired original admission was not denied", err)
				}
			}
		})
	}
}
