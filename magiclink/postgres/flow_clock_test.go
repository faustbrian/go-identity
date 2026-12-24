package magiclinkpostgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
)

// magicLinkClockSkews stamp one clock ahead of or behind the other: within
// identity.MaximumStampLead both directions are admitted, beyond it refused.
var magicLinkClockSkews = []struct {
	name     string
	ahead    time.Duration
	admitted bool
}{
	{"2s ahead", 2 * time.Second, true},
	{"100ms behind", -100 * time.Millisecond, true},
	{"beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
}

// TestConsumptionScopeOrdersGrantWithinFlowAcrossClocks signs grants the
// database clock stamped before or after the application-stamped browser
// flow, and judges each consumption on database time.
func TestConsumptionScopeOrdersGrantWithinFlowAcrossClocks(t *testing.T) {
	p, selected := signedRequestScopeFixture(t)
	spec, _ := p.original.Feature()
	flow, _ := p.flow.Bindings()
	id, _ := identity.NewCommandID()
	r := magiclink.ConsumeRequest{TenantID: spec.Binding.TenantID, CommandID: id, PreAuthID: identity.PreAuthTransactionID(spec.Binding.AnonymousFlowID), Callback: p.request.Callback, Origin: "https://app.test", Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "ingress"}}}}
	for _, tc := range magicLinkClockSkews {
		t.Run("application flow "+tc.name, func(t *testing.T) {
			s := selected
			s.issued = flow.Binding.IssuedAt.Add(-tc.ahead).Truncate(time.Second)
			s.expires = s.issued.Add(time.Minute)
			payload, err := p.payload(s)
			if err != nil {
				t.Fatal(err)
			}
			payload.ID = string(spec.Binding.CommandID)
			grant := signConsumptionScope(t, payload, s.issued)
			_, err = p.service.validateConsumptionScope(r, p.flow, grant, spec.Binding.CommandID, s.recipient, s.issued)
			if (err == nil) != tc.admitted {
				t.Fatal("grant ordered within its flow across clocks", tc.ahead, err)
			}
		})
	}
}

// TestGrantInstantJudgesDatabaseStampOnApplicationClock judges a grant the
// database clock stamped on an application clock behind and ahead of it, as
// consume, the rate source, the prospective origin and delivery generation
// do before validateConsumptionScope, Possession.Authorize or Verify.
func TestGrantInstantJudgesDatabaseStampOnApplicationClock(t *testing.T) {
	p, selected := signedRequestScopeFixture(t)
	spec, _ := p.original.Feature()
	id, _ := identity.NewCommandID()
	r := magiclink.ConsumeRequest{TenantID: spec.Binding.TenantID, CommandID: id, PreAuthID: identity.PreAuthTransactionID(spec.Binding.AnonymousFlowID), Callback: p.request.Callback, Origin: "https://app.test", Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "ingress"}}}}
	payload, err := p.payload(selected)
	if err != nil {
		t.Fatal(err)
	}
	payload.ID = string(spec.Binding.CommandID)
	grant := signConsumptionScope(t, payload, selected.issued)
	for _, tc := range magicLinkClockSkews {
		t.Run("database "+tc.name, func(t *testing.T) {
			at, err := grantInstant(selected.issued.Add(-tc.ahead), selected.issued)
			if err == nil {
				_, err = p.service.validateConsumptionScope(r, p.flow, grant, spec.Binding.CommandID, selected.recipient, at)
			}
			if (err == nil) != tc.admitted {
				t.Fatal("database-stamped grant on the application clock", tc.ahead, err)
			}
		})
	}
	if at, err := grantInstant(selected.expires, selected.issued); err != nil || !at.Equal(selected.expires) {
		t.Fatal("grant deadline judged before the application clock", err)
	}
}

// TestGrantClockReadsTheConfiguredIssuerClock pins the clock the grant
// checks after ReadMagicLinkOrigin and in delivery generation judge on: the
// capability issuer's configured Crypto.Clock, not the process clock.
func TestGrantClockReadsTheConfiguredIssuerClock(t *testing.T) {
	configured := time.Date(2026, 12, 12, 12, 0, 0, 0, time.FixedZone("x", 3600))
	var config RequestConfig
	config.Issuer.Crypto.Clock = func() time.Time { return configured }
	s := &RequestService{config: func() RequestConfig { return config }}
	if got := s.grantClock(); !got.Equal(configured) || got.Location() != time.UTC {
		t.Fatal("grant checks did not read the configured issuer clock", got)
	}
	at, err := grantInstant(s.grantClock(), configured.Add(2*time.Second))
	if err != nil || !at.Equal(configured.Add(2*time.Second)) {
		t.Fatal("grant stamped within the lead of the configured clock refused", err)
	}
	if _, err := grantInstant(s.grantClock(), configured.Add(identity.MaximumStampLead+time.Second)); err == nil {
		t.Fatal("grant stamped beyond the lead of the configured clock admitted")
	}
}
