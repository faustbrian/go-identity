//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

// m24SkewedClock is the application clock shifted from the host clock that
// PostgreSQL shares in these tests.
type m24SkewedClock struct{ offset time.Duration }

func (c m24SkewedClock) Now() time.Time { return time.Now().Add(c.offset) }

// TestImpersonationAcrossClocksPostgres runs request, approval, stoppable
// start, derived use and self-stop with the application clock ahead of and
// behind PostgreSQL. The actor's password+TOTP session is stamped on the
// application clock and judged on database time while preparing and applying
// commands; approval decisions and the activation start are stamped on
// database time and judged on the application clock by the start preflight,
// derived use and stop. Within identity.MaximumStampLead every step succeeds.
func TestImpersonationAcrossClocksPostgres(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		// Two seconds is far beyond any host-to-database offset or runner
		// delay while staying well inside the bound, so a reverted site fails.
		{"database trailing the application by 2s", 2 * time.Second},
		{"database leading the application by 2s", -2 * time.Second},
		{"database trailing the application by 100ms", 100 * time.Millisecond},
		{"database leading the application by 100ms", -100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := m24SkewedClock{offset: tc.offset}
			m24Now = app.Now
			t.Cleanup(func() { m24Now = time.Now })
			ctx, pool := newImpersonationStorageDatabase(t)
			_, cfg, requester, approver := newM24ServiceFixture(t, ctx, pool)
			cfg.Session.Validation.Clock = app
			for _, migration := range m24Must((SelfStopMigrationSource{}).Load(ctx))[1:] {
				m24Exec(t, ctx, pool, migration.UpSQL())
			}
			policy := &m24SelfStopAuthorization{activation: &m24ActivationAuthorization{legacy: cfg.Authorization.(*m24Authorization)}}
			cfg.Authorization = policy
			lookupKey := m24Must(session.NewDigestKey(7, bytes.Repeat([]byte{71}, 32)))
			service := m24Must(NewServiceWithSelfStop(pool, cfg, ActivationConfig{LookupKey: lookupKey}))
			requestID := m24Must(identity.NewCommandID())
			request, err := service.PrepareRequest(ctx, RequestInput{
				Authentication: requester, CommandID: requestID, Target: "target-user",
				Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
				Reason:   m24Must(impersonation.NewReason("private support case request")),
				Duration: 10 * time.Minute, Network: "192.0.2.11",
			})
			if err != nil {
				t.Fatal("request preparation refused an actor session stamped on the application clock", err)
			}
			policy.grantID = string(requestID)
			if result, err := service.Execute(ctx, request); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("request did not commit across clocks", result.Outcome, err)
			}
			approval, err := service.PrepareApproval(ctx, ApproveInput{
				Authentication: approver, CommandID: m24Must(identity.NewCommandID()),
				GrantID: impersonation.GrantID(requestID), ExpectedVersion: 1,
				Reason: m24Must(impersonation.NewReason("private distinct administrator approval")), Network: "192.0.2.12",
			})
			if err != nil {
				t.Fatal("approval preparation refused across clocks", err)
			}
			if result, err := service.Execute(ctx, approval); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("approval did not commit across clocks", result.Outcome, err)
			}
			start, err := service.PrepareStart(ctx, StartInput{
				Authentication: requester, CommandID: m24Must(identity.NewCommandID()),
				GrantID: impersonation.GrantID(requestID), ExpectedVersion: 2, Network: "192.0.2.11",
			})
			if err != nil {
				t.Fatal("start preflight refused a database-stamped approval or an application-stamped session", err)
			}
			activated, err := service.ExecuteStoppableStart(ctx, start)
			if err != nil || activated.Receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("activation did not commit across clocks", activated.Receipt.Outcome, err)
			}
			bearer := m24Must(activated.Credential.Reveal())
			csrf := m24Must(session.ParseCSRFToken(m24Must(activated.StopCSRF.Reveal())))
			use := UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}
			if _, err := service.ValidateUse(ctx, use); err != nil {
				t.Fatal("derived use refused a database-stamped activation start", err)
			}
			input := StopInput{Authentication: StopAuthentication{Tenant: requester.Tenant, Bearer: bearer, CSRF: csrf}, CommandID: m24Must(identity.NewCommandID()), Network: "192.0.2.11"}
			prepared, err := service.PrepareStop(ctx, input)
			if err != nil {
				t.Fatal("stop refused a database-stamped activation start", err)
			}
			policy.activation.legacy.recovery[string(input.CommandID)] = m24Must(prepared.Binding())
			stopped, err := service.ExecuteStop(ctx, prepared, requester.Bearer)
			if err != nil || stopped.Receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("stop did not commit across clocks", stopped.Receipt.Outcome, err)
			}
			if _, err := service.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("derived credential remained usable after stop", err)
			}
		})
	}
}

// TestImpersonationActorBeyondMaximumStampLeadPostgres keeps the refusal: an
// actor session stamped further ahead of database time than
// identity.MaximumStampLead cannot prepare a command.
func TestImpersonationActorBeyondMaximumStampLeadPostgres(t *testing.T) {
	ahead := identity.MaximumStampLead + 3*time.Second
	m24Now = func() time.Time { return time.Now().Add(ahead) }
	t.Cleanup(func() { m24Now = time.Now })
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, requester, _ := newM24ServiceFixture(t, ctx, pool)
	cfg.Session.Validation.Clock = m24SkewedClock{offset: ahead}
	service := m24Must(NewService(pool, cfg))
	_, err := service.PrepareRequest(context.WithoutCancel(ctx), RequestInput{
		Authentication: requester, CommandID: m24Must(identity.NewCommandID()), Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	})
	if !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("an actor session beyond the maximum stamp lead was not refused", err)
	}
}
