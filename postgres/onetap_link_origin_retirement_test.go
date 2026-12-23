package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// A link start's retirement names its initiating user, retires the link
// grant, and recovers only that user's committed link start.
func TestOneTapLinkOriginRetirementRetiresOnlyTheUsersLinkStart(t *testing.T) {
	b, source := oneTapRetirementBinding(), oneTapRetirementSource()
	if _, err := NewOneTapLinkOriginRetirementCommand(b, source, ""); err == nil {
		t.Fatal("a link retirement without its user was admitted")
	}
	command, err := NewOneTapLinkOriginRetirementCommand(b, source, "member-a")
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := decodeOneTapOriginRetirement(command)
	if !ok || scope.OriginUserID != "member-a" || scope.GrantPurpose != oneTapLinkCallbackPurpose || scope.Source != source {
		t.Fatal("the link retirement lost its user or grant purpose")
	}
	anonymous, err := NewOneTapOriginRetirementCommand(b, source)
	if err != nil {
		t.Fatal(err)
	}
	if anonymousScope, ok := decodeOneTapOriginRetirement(anonymous); !ok || anonymousScope.OriginUserID != "" || anonymousScope.GrantPurpose != oneTapCallbackPurpose {
		t.Fatal("the anonymous retirement scope changed")
	}

	start, _, final := oneTapLinkStartFixture(t)
	final.Audits[0].RetentionClass = "protected"
	fingerprint := [32]byte{72}
	wire, err := encodeFeaturePlan(start, fingerprint, final)
	if err != nil {
		t.Fatal(err)
	}
	safe := commandSafeFields(start, &final.Feature.Operation)
	linkScope := OneTapOriginRetirementScope{TenantID: start.TenantID, OriginCommandID: start.CommandID, FlowID: identity.PreAuthTransactionID(start.RecordID),
		GrantPurpose: oneTapLinkCallbackPurpose, OriginUserID: start.UserID, Source: source}
	if got, err := decodeOneTapOriginRetirementGrant(linkScope, safe, fingerprint[:], wire); err != nil || got != final.CapabilityIssuance.Grants[0] {
		t.Fatal("the link retirement did not recover the original link grant", err)
	}
	for name, alter := range map[string]func(*OneTapOriginRetirementScope){
		"another user":    func(s *OneTapOriginRetirementScope) { s.OriginUserID = "member-b" },
		"no user":         func(s *OneTapOriginRetirementScope) { s.OriginUserID = "" },
		"sign-in purpose": func(s *OneTapOriginRetirementScope) { s.GrantPurpose, s.OriginUserID = oneTapCallbackPurpose, "" },
		"other purpose":   func(s *OneTapOriginRetirementScope) { s.GrantPurpose = "identity.oauth.callback" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := linkScope
			alter(&candidate)
			if grant, err := decodeOneTapOriginRetirementGrant(candidate, safe, fingerprint[:], wire); err == nil || grant != (CapabilityPlan{}) {
				t.Fatal("a mismatched retirement recovered the link grant")
			}
		})
	}

	// A link-scoped retirement never recovers an anonymous start's grant.
	signin, _, signinFinal := oneTapStartPreparationFixture(t)
	signin.CorrelationID = string(signin.CommandID)
	signinFinal.Audits[0].RetentionClass = "protected"
	signinWire, err := encodeFeaturePlan(signin, fingerprint, signinFinal)
	if err != nil {
		t.Fatal(err)
	}
	signinSafe := commandSafeFields(signin, &signinFinal.Feature.Operation)
	borrowed := OneTapOriginRetirementScope{TenantID: signin.TenantID, OriginCommandID: signin.CommandID, FlowID: identity.PreAuthTransactionID(signin.AnonymousFlowID),
		GrantPurpose: oneTapLinkCallbackPurpose, OriginUserID: "member-a", Source: source}
	if grant, err := decodeOneTapOriginRetirementGrant(borrowed, signinSafe, fingerprint[:], signinWire); err == nil || grant != (CapabilityPlan{}) {
		t.Fatal("a link retirement recovered an anonymous start's grant")
	}
}
