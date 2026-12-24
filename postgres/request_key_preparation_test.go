package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestRequestKeyPreparationMigrationPreservesHistory(t *testing.T) {
	base := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}
	original, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	upgrade := RequestKeyPreparationMigrationSource{Base: base, Version: 11}
	history, err := upgrade.Load(context.Background())
	if err != nil || len(history) != len(original)+1 || history[len(original)].DownSQL() != "" {
		t.Fatal("invalid forward migration", err)
	}
	for i, m := range original {
		if history[i] != m {
			t.Fatal("installed history rewritten")
		}
	}
	for _, bad := range []RequestKeyPreparationMigrationSource{{}, {Base: base, Version: 10}} {
		if h, err := bad.Load(context.Background()); err == nil || h != nil {
			t.Fatal("invalid history accepted")
		}
	}
	if h, err := upgrade.Load(nil); err == nil || h != nil {
		t.Fatal("nil migration context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if h, err := upgrade.Load(ctx); !errors.Is(err, context.Canceled) || h != nil {
		t.Fatal("cancelled history returned")
	}
}

type requestPreparationParticipant struct {
	scopeFeatureParticipant
	prepare func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error)
	restore func(context.Context, RequestKeyPreparationBinding, []byte) (identity.CommandBinding, error)
	expiry  func(context.Context, RequestKeyPreparationBinding, []byte) (identity.CommandBinding, time.Time, error)
}

func (p *requestPreparationParticipant) RestoreRequestKeyExpiry(ctx context.Context, b RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, time.Time, error) {
	return p.expiry(ctx, b, wire)
}

func (p *requestPreparationParticipant) RestoreRequestKey(ctx context.Context, b RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	return p.restore(ctx, b, wire)
}

func (p *requestPreparationParticipant) PrepareRequestKey(ctx context.Context, b RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	return p.prepare(ctx, b, intent)
}

func TestRequestKeyPreparationRequiresExactRegisteredOwner(t *testing.T) {
	_, command, plan := featurePlanFixture(t)
	s, _ := command.Feature()
	owner := &requestPreparationParticipant{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{s.Operation}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	plan.Feature.Contributor = owner.Descriptor()
	c := &Coordinator{registry: registry}
	scope := RequestKeyScope{TenantID: "tenant", ActorID: "actor", Method: "POST", RouteID: s.Operation.OperationID}
	if err := c.validateRequestPreparation(scope, *plan.Feature, owner); err != nil {
		t.Fatal("exact owner rejected", err)
	}
	foreign := &requestPreparationParticipant{scopeFeatureParticipant: owner.scopeFeatureParticipant}
	for _, bad := range []RequestKeyPreparationContributor{nil, foreign} {
		if err := c.validateRequestPreparation(scope, *plan.Feature, bad); err == nil {
			t.Fatal("unregistered preparation owner accepted")
		}
	}
	scope.RouteID = "identity.other.send"
	if err := c.validateRequestPreparation(scope, *plan.Feature, owner); err == nil {
		t.Fatal("cross-route preparation admitted")
	}
}

func TestReadPreparedRequestKeyRequiresConfiguredNativeOwner(t *testing.T) {
	var c Coordinator
	key, _ := identity.NewIdempotencyKey([]byte("request-key"))
	intent, _ := identity.NewRequestIntent(nil)
	if b, wire, found, err := c.ReadPreparedRequestKey(context.Background(), RequestKeyScope{}, key, intent, requestKeyUnitCaller(RequestKeyScope{}), FeatureRegistration{}, nil); err == nil || found || wire != nil || b != (RequestKeyPreparationBinding{}) {
		t.Fatal("unconfigured read-only lookup exported original input")
	}
}

func TestRequestKeyPreparationCallbackBoundsAndRedaction(t *testing.T) {
	intent, _ := identity.NewRequestIntent(nil)
	for name, callback := range map[string]func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error){
		"empty": func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			return nil, nil
		},
		"oversized": func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			return make([]byte, 1048577), nil
		},
		"private error": func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			return []byte{1}, errors.New("private-diagnostic")
		},
		"panic": func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			panic("private-diagnostic")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := &requestPreparationParticipant{prepare: callback}
			wire, err := generateRequestPreparation(context.Background(), p, RequestKeyPreparationBinding{}, intent)
			if err == nil || wire != nil || err.Error() == "private-diagnostic" {
				t.Fatal("unsafe preparation returned usable custody")
			}
		})
	}
	wire := []byte{1, 2, 3}
	p := &requestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
		return wire, nil
	}}
	got, err := generateRequestPreparation(context.Background(), p, RequestKeyPreparationBinding{}, intent)
	if err != nil || len(got) != 3 {
		t.Fatal("valid ciphertext rejected", err)
	}
	got[0] = 4
	if wire[0] != 1 {
		t.Fatal("borrowed output retained")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.prepare = func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
		t.Fatal("cancelled callback invoked")
		return nil, nil
	}
	if got, err := generateRequestPreparation(ctx, p, RequestKeyPreparationBinding{}, intent); err == nil || got != nil {
		t.Fatal("cancelled preparation accepted")
	}
}

type phoneRequestPreparationParticipant struct {
	phoneReservationProbe
	prepare func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error)
}

func (*phoneRequestPreparationParticipant) PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
	return nil, errors.New("legacy preparation must not run in the selected phone lane")
}

func (p *phoneRequestPreparationParticipant) PreparePhonePasswordResetRequestKey(ctx context.Context, b RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, identity.UserID, error) {
	return p.prepare(ctx, b, intent)
}

func TestPhoneRequestPreparationPreservesSameInvocationSubject(t *testing.T) {
	intent, _ := identity.NewRequestIntent(nil)
	binding := RequestKeyPreparationBinding{Scope: RequestKeyScope{TenantID: "tenant", ActorID: "not-the-recipient"}}
	wire := []byte{1, 2, 3}
	for _, subject := range []identity.UserID{"recipient"} {
		calls := 0
		owner := &phoneRequestPreparationParticipant{prepare: func(_ context.Context, b RequestKeyPreparationBinding, got identity.RequestIntent) ([]byte, identity.UserID, error) {
			calls++
			if b != binding {
				t.Fatal("original preparation binding changed")
			}
			return wire, subject, nil
		}}
		got, recipient, _, err := generatePhonePasswordResetRequestPreparation(t.Context(), owner, binding, intent, false)
		if err != nil || recipient != subject || calls != 1 || len(got) != 3 {
			t.Fatal("ciphertext and original recipient were not obtained together", err)
		}
		got[0] = 9
		if wire[0] != 1 {
			t.Fatal("native ciphertext was not copied")
		}
	}
	for _, mode := range []string{"panic", "error", "empty", "large", "missing-subject", "invalid-subject", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			owner := &phoneRequestPreparationParticipant{prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error) {
				switch mode {
				case "panic":
					panic("private phone preparation")
				case "error":
					return wire, "recipient", errors.New("private phone preparation")
				case "empty":
					return nil, "recipient", nil
				case "large":
					return make([]byte, maximumPreparationCiphertext+1), "recipient", nil
				case "invalid-subject":
					return wire, "not a subject", nil
				case "missing-subject":
					return wire, "", nil
				case "cancel":
					cancel()
				}
				return wire, "recipient", nil
			}}
			got, subject, _, err := generatePhonePasswordResetRequestPreparation(ctx, owner, binding, intent, false)
			if err == nil || got != nil || subject != "" || err.Error() == "private phone preparation" {
				t.Fatal("failed callback disclosed subject or ciphertext", err)
			}
		})
	}
}

func TestPhoneRequestPreparationSelectionRequiresNativeOwner(t *testing.T) {
	owner := &phoneRequestPreparationParticipant{}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	feature := FeatureRegistration{Operation: owner.FeatureOperations()[0], Contributor: owner.Descriptor()}
	scope := RequestKeyScope{TenantID: "tenant", ActorID: "actor", Method: "POST", RouteID: feature.Operation.OperationID}
	c := &Coordinator{registry: registry, requestKeys: &RequestKeyConfig{PhonePasswordResetRequestPreparationProvenance: true}}
	if err := c.validateRequestPreparation(scope, feature, owner); err != nil {
		t.Fatal("exact native phone owner rejected", err)
	}
	legacy := &legacyPhonePreparationParticipant{}
	registry, err = NewContributorRegistry([]Contributor{legacy})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	if err := c.validateRequestPreparation(scope, feature, legacy); err == nil {
		t.Fatal("selected new writer silently fell back to the legacy callback")
	}
	c.requestKeys.PhonePasswordResetRequestPreparationProvenance = false
	if err := c.validateRequestPreparation(scope, feature, legacy); err != nil {
		t.Fatal("unselected legacy owner stopped working", err)
	}
}

type legacyPhonePreparationParticipant struct{ phoneReservationProbe }

func (*legacyPhonePreparationParticipant) PrepareRequestKey(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
	return []byte{1}, nil
}
