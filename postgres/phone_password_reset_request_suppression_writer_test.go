package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

// phoneSuppressionParticipant is a native phone owner that reports a
// preparation outcome: a subject or a suppressed request.
type phoneSuppressionParticipant struct {
	phoneRequestPreparationParticipant
	outcome func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error)
}

func (p *phoneSuppressionParticipant) PreparePhonePasswordResetRequestKeyOutcome(ctx context.Context, b RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error) {
	return p.outcome(ctx, b, intent)
}

var _ PhonePasswordResetRequestKeySuppressionContributor = (*phoneSuppressionParticipant)(nil)

func TestPhoneSuppressionConfigRequiresProvenance(t *testing.T) {
	keys, err := NewRequestKeyConfig("phone-suppression", [32]byte{8}, CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		provenance, suppression, valid bool
	}{{false, false, true}, {true, false, true}, {true, true, true}, {false, true, false}} {
		keys.PhonePasswordResetRequestPreparationProvenance, keys.PhonePasswordResetRequestSuppression = c.provenance, c.suppression
		if validRequestKeyConfig(keys) != c.valid {
			t.Fatal("suppression config validity", c)
		}
	}
}

func TestPhoneSuppressionSelectionRequiresSuppressingOwner(t *testing.T) {
	plain := &phoneRequestPreparationParticipant{}
	registry, err := NewContributorRegistry([]Contributor{plain})
	if err != nil {
		t.Fatal(err)
	}
	feature := FeatureRegistration{Operation: plain.FeatureOperations()[0], Contributor: plain.Descriptor()}
	scope := RequestKeyScope{TenantID: "tenant", ActorID: "actor", Method: "POST", RouteID: feature.Operation.OperationID}
	c := &Coordinator{registry: registry, requestKeys: &RequestKeyConfig{PhonePasswordResetRequestPreparationProvenance: true, PhonePasswordResetRequestSuppression: true}}
	if err := c.validateRequestPreparation(scope, feature, plain); err == nil {
		t.Fatal("suppression accepted an owner that cannot report suppression")
	}
	suppressing := &phoneSuppressionParticipant{}
	if c.registry, err = NewContributorRegistry([]Contributor{suppressing}); err != nil {
		t.Fatal(err)
	}
	if err := c.validateRequestPreparation(scope, feature, suppressing); err != nil {
		t.Fatal("suppressing native owner rejected", err)
	}
	// Without the opt-in the plain provenance owner keeps working.
	c.registry = registry
	c.requestKeys.PhonePasswordResetRequestSuppression = false
	if err := c.validateRequestPreparation(scope, feature, plain); err != nil {
		t.Fatal("unselected suppression broke the provenance owner", err)
	}
}

func TestPhoneSuppressionOutcomeIsExactlyOne(t *testing.T) {
	intent, _ := identity.NewRequestIntent(nil)
	binding := RequestKeyPreparationBinding{Scope: RequestKeyScope{TenantID: "tenant", ActorID: "not-the-recipient"}}
	wire := []byte{1, 2, 3}
	owner := func(outcome PhonePasswordResetRequestPreparationOutcome, err error) *phoneSuppressionParticipant {
		return &phoneSuppressionParticipant{
			phoneRequestPreparationParticipant: phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
				t.Fatal("the subject-only callback ran under suppression")
				return nil, "", nil
			}},
			outcome: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error) {
				return wire, outcome, err
			},
		}
	}
	for name, c := range map[string]struct {
		outcome    PhonePasswordResetRequestPreparationOutcome
		err        error
		subject    identity.UserID
		suppressed bool
		ok         bool
	}{
		"subject":        {outcome: PhonePasswordResetRequestPreparationOutcome{Subject: "recipient"}, subject: "recipient", ok: true},
		"suppressed":     {outcome: PhonePasswordResetRequestPreparationOutcome{Suppressed: true}, suppressed: true, ok: true},
		"both":           {outcome: PhonePasswordResetRequestPreparationOutcome{Subject: "recipient", Suppressed: true}},
		"neither":        {outcome: PhonePasswordResetRequestPreparationOutcome{}},
		"invalid":        {outcome: PhonePasswordResetRequestPreparationOutcome{Subject: "not a subject"}},
		"owner error":    {outcome: PhonePasswordResetRequestPreparationOutcome{Suppressed: true}, err: errors.New("private")},
		"error subject":  {outcome: PhonePasswordResetRequestPreparationOutcome{Subject: "recipient"}, err: errors.New("private")},
		"error neither":  {err: errors.New("private")},
		"suppress empty": {outcome: PhonePasswordResetRequestPreparationOutcome{Suppressed: true, Subject: ""}, suppressed: true, ok: true},
	} {
		got, subject, suppressed, err := generatePhonePasswordResetRequestPreparation(t.Context(), owner(c.outcome, c.err), binding, intent, true)
		if c.ok != (err == nil) || subject != c.subject || suppressed != c.suppressed || c.ok != (got != nil) {
			t.Fatal("outcome", name, subject, suppressed, err)
		}
	}
	// Without suppression selected the subject callback alone runs, even on a
	// suppressing owner.
	plain := &phoneSuppressionParticipant{
		phoneRequestPreparationParticipant: phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
			return wire, "recipient", nil
		}},
		outcome: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, PhonePasswordResetRequestPreparationOutcome, error) {
			t.Fatal("the outcome callback ran without suppression")
			return nil, PhonePasswordResetRequestPreparationOutcome{}, nil
		},
	}
	if _, subject, suppressed, err := generatePhonePasswordResetRequestPreparation(t.Context(), plain, binding, intent, false); err != nil || subject != "recipient" || suppressed {
		t.Fatal("unselected suppression changed the subject path", err)
	}
}

func TestPhoneSuppressionStorageCheckRequiresOptIn(t *testing.T) {
	if err := (*Coordinator)(nil).CheckPhonePasswordResetRequestSuppressionStorage(t.Context()); err == nil {
		t.Fatal("nil coordinator checked")
	}
	c := &Coordinator{requestKeys: &RequestKeyConfig{PhonePasswordResetRequestPreparationProvenance: true}}
	if err := c.CheckPhonePasswordResetRequestSuppressionStorage(t.Context()); err == nil {
		t.Fatal("storage check ran without the suppression opt-in")
	}
}

// The startup check compares exactly what the expansion installs.
func TestPhoneSuppressionStorageDefinitionsMatchMigration(t *testing.T) {
	if !strings.Contains(phoneResetRequestSuppressionSQL, "guard_phone_reset_request_preparation_suppressed() RETURNS trigger\n LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$"+phoneResetRequestSuppressionGuardBody+"$$;") {
		t.Fatal("startup guard body differs from the migrated guard")
	}
	if !strings.Contains(phoneResetRequestSuppressionShapeDefinition, "(request_preparation_identity IS NOT NULL)") {
		t.Fatal("startup shape definition lost the NULL-identity clause")
	}
}
