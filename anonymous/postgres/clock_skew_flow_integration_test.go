//go:build integration

package anonymouspostgres_test

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/session"
)

// anonymousOffsetClock is the application clock shifted from the host clock
// that PostgreSQL shares in these tests.
type anonymousOffsetClock struct{ offset time.Duration }

func (c anonymousOffsetClock) Now() time.Time { return time.Now().Add(c.offset) }

// anonymousSkews are the application clock offsets the flows run at. Two
// seconds is far beyond any host-to-database offset while staying inside
// identity.MaximumStampLead; three seconds past the lead must be refused.
func anonymousSkews() []struct {
	name     string
	offset   time.Duration
	admitted bool
} {
	beyond := identity.MaximumStampLead + 3*time.Second
	return []struct {
		name     string
		offset   time.Duration
		admitted bool
	}{
		{"database trailing the application by 2s", 2 * time.Second, true},
		{"database leading the application by 2s", -2 * time.Second, true},
		{"database trailing beyond the maximum lead", beyond, false},
		{"database leading beyond the maximum lead", -beyond, false},
	}
}

// TestAnonymousSelfDeletionAcrossClocksPostgres runs the public self-deletion
// with the deletion service's application clock ahead of and behind
// PostgreSQL. Preparation is stamped on database time and the observation
// deadline on the application clock; each is judged against the other clock.
func TestAnonymousSelfDeletionAcrossClocksPostgres(t *testing.T) {
	for _, tc := range anonymousSkews() {
		t.Run(tc.name, func(t *testing.T) {
			group := "skew"
			if !tc.admitted {
				group = "skew-refused"
			}
			testNativePublicAnonymousSelfDeletion(t, group, tc.offset)
		})
	}
}

// TestAnonymousUpgradeAcrossClocksPostgres runs the public upgrade with the
// guest validation clock ahead of and behind PostgreSQL. Started is stamped
// on database time and judged on the application clock.
func TestAnonymousUpgradeAcrossClocksPostgres(t *testing.T) {
	for _, tc := range anonymousSkews() {
		if tc.offset > 0 && !tc.admitted {
			// Every upgrade stamp is database time and its deadline is judged on
			// the application clock, so a leading application clock only
			// shortens the window; the refused direction is a trailing one.
			tc.admitted = true
		}
		t.Run(tc.name, func(t *testing.T) {
			f := newPublicAnonymousFixture(t, publicAnonymousFixtureOptions{})
			signin := f.fresh()
			guestResult, err := f.service.Signin(f.ctx, signin)
			if err != nil {
				t.Fatal(err)
			}
			guest, _ := guestResult.Session.Session.Bindings()
			target := newAnonymousUpgradeTarget(t, f, guest.Remember)
			proof := target.verify(t, f)
			config := anonymousUpgradeConfiguration(t, f, target)
			config.Guest.Validation.Clock = anonymousOffsetClock{offset: tc.offset}
			service, err := anonymouspg.NewUpgradeService(f.pool, config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			repository, err := anonymouspg.NewRepository(f.pool, f.config.Repository)
			if err != nil {
				t.Fatal(err)
			}
			source, err := repository.Read(f.ctx, anonymous.SubjectQuery{TenantID: guest.TenantID, UserID: guest.UserID})
			if err != nil {
				t.Fatal(err)
			}
			credential, err := session.NewCredential(session.CredentialCookie, guestResult.Session.Token)
			if err != nil {
				t.Fatal(err)
			}
			key, _ := identity.NewIdempotencyKey([]byte("native-anonymous-upgrade-skew"))
			caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(guest.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(upgradeTargetID)}, Action: "identity.anonymous.upgrade", Resource: authorization.Resource{Type: "anonymous", ID: authorization.ResourceID(guest.UserID)}}}
			r := anonymous.UpgradeRequest{TenantID: guest.TenantID, TargetSession: target.bearer, TargetProof: proof, TargetCSRF: target.csrf, Guest: credential, GuestCSRF: guestResult.CSRFToken, Plan: anonymous.MergePlan{Source: source, Target: identity.SubjectID(upgradeTargetID)}, Remember: guest.Remember, Caller: caller, Origin: signin.Origin, Network: signin.Network, Device: signin.Device, IdempotencyKey: key}
			out, err := service.Upgrade(f.ctx, r)
			committed := err == nil && out.Outcome == identity.CommitOutcomeCommitted
			if committed != tc.admitted {
				t.Fatal("upgrade across clocks", tc.offset, err, out.Outcome)
			}
			t.Logf("offset %v: outcome %v err %v", tc.offset, out.Outcome, err)
		})
	}
}
