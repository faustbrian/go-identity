package identityhttp_test

import (
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// This is the constructor's closed policy-admission contract, not evidence of
// bearer authentication. The selected organization leaf must independently
// prove strict header acquisition and reject ambient-cookie fallback.
func TestCanonicalOrganizationSelectsOnlyExactBearerMutationPolicies(t *testing.T) {
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	bearer := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
	for _, operation := range []string{"identity.organization.create", "identity.organization.update", "identity.organization.active-set", "identity.organization.member.add", "identity.organization.member.update", "identity.organization.member.remove", "identity.organization.member.leave", "identity.organization.invitation-send", "identity.organization.invitation.accept", "identity.organization.invitation.resend", "identity.organization.invitation.cancel", "identity.organization.invitation.reject", "identity.organization.invitation.expire", "identity.organization.owner-transfer", "identity.organization.archive", "identity.organization.restore", "identity.organization.deletion-plan", "identity.organization.delete", "identity.organization.team.member-add", "identity.organization.team.member-remove", "identity.organization.team.create", "identity.organization.team.update", "identity.organization.team.delete", "identity.organization.role.create", "identity.organization.role.update", "identity.organization.role.delete"} {
		t.Run(operation, func(t *testing.T) {
			config := identityhttp.CanonicalOperationConfig{Owner: "organization", OperationID: operation, Handler: handler, CSRF: bearer, MaximumSerializedBytes: 16384}
			selected, err := identityhttp.NewCanonicalOperation(config)
			if err != nil || selected.Route.CSRF != bearer || selected.Record.CSRFOrigin != bearer {
				t.Fatal("exact bearer-only organization mutation rejected", err)
			}
			for _, change := range []func(*identityhttp.CSRFPolicy){
				func(p *identityhttp.CSRFPolicy) { p.TokenHeader = "X-CSRF-Token" },
				func(p *identityhttp.CSRFPolicy) { p.TokenMaximumAge = time.Minute },
				func(p *identityhttp.CSRFPolicy) { p.RefererFallback = identityhttp.RefererFallbackSameOriginHTTPS },
			} {
				invalid := config
				change(&invalid.CSRF)
				if _, err := identityhttp.NewCanonicalOperation(invalid); err == nil {
					t.Fatal("mixed bearer/cookie CSRF policy admitted")
				}
			}
			// The original cookie-protected catalog profile remains explicit and
			// unchanged; choosing bearer does not relax the cookie profile.
			config.CSRF = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny}
			original, err := identityhttp.NewCanonicalOperation(config)
			if err != nil || original.Route.CSRF.Mode == identityhttp.CSRFNone {
				t.Fatal("canonical cookie protection changed", err)
			}
			config.CSRF = identityhttp.CSRFPolicy{}
			if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
				t.Fatal("missing explicit security profile accepted")
			}
		})
	}
	for _, operation := range []string{"identity.organization.team.active-set"} {
		if _, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "organization", OperationID: operation, Handler: handler, CSRF: bearer, MaximumSerializedBytes: 16384}); err == nil {
			t.Fatal("bearer exception leaked to unselected operation", operation)
		}
	}
}

func TestCanonicalActiveTeamSelectsExactStoredSessionCSRF(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	config := identityhttp.CanonicalOperationConfig{
		Owner: "organization", OperationID: "identity.organization.team.active-set",
		Handler: http.NotFoundHandler(), CSRF: stored, MaximumSerializedBytes: 16384,
	}
	selected, err := identityhttp.NewCanonicalOperation(config)
	if err != nil {
		t.Fatal("original stored synchronizer was not selectable", err)
	}
	if selected.Route.CSRF != stored || selected.Record.CSRFOrigin != stored || selected.Record.Idempotency != "keyed" ||
		selected.Route.Method != http.MethodPost || selected.Route.Path != "/v1/organization/team/active-set" || selected.Route.RatePolicy != "rate.safe" {
		t.Fatal("native cookie selection changed the active-team route contract")
	}
	for _, invalid := range []identityhttp.CSRFPolicy{
		{Mode: identityhttp.CSRFNone},
		{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
		{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
	} {
		config.CSRF = invalid
		if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
			t.Fatalf("accepted alternate active-team CSRF profile: %+v", invalid)
		}
	}
}
