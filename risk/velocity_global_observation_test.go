package risk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// A global observation is sealed by the native owner from the exact chain and
// its primary-timed check, and only that owner's verifier reads it.
func TestVelocityGlobalObservationIsSealedByTheNativeOwner(t *testing.T) {
	j, _, native, verifier := risk.NewVelocityRecoveryAuthorities()
	lb, b := publicationFacts()
	ok := func(context.Context) error { return nil }
	l, _ := j.Lease(lb, ok)
	c, _ := j.Closure(l, b, ok)
	p, _ := native.AcknowledgePublication(context.Background(), l, c)
	k, _ := j.AcknowledgeConfirmation(context.Background(), l, c, p, ok)
	a, _ := native.AcknowledgeNativeConfirmation(context.Background(), l, c, p, k)
	primary := time.Date(2026, 12, 23, 1, 2, 3, 4000, time.UTC)
	healthy := true
	timed := func(context.Context) (time.Time, error) {
		if !healthy {
			return time.Time{}, errors.New("private primary failure")
		}
		return primary, nil
	}
	h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, timed)
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	opened, got, err := native.ObserveGlobal(context.Background(), cascade, l, c, p, k, a, h)
	if err != nil || got != b {
		t.Fatal("observation not opened on the exact chain", err)
	}
	// An opened handle is not an observation; only its own issuer releases it.
	_, _, otherIssuer, _ := risk.NewVelocityRecoveryAuthorities()
	if o, err := otherIssuer.ReleaseGlobal(context.Background(), opened); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservation{}) {
		t.Fatal("foreign issuer released the observation", err)
	}
	if o, err := native.ReleaseGlobal(context.Background(), risk.VelocityGlobalObservationHandle{}); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservation{}) {
		t.Fatal("zero handle released", err)
	}
	o, err := native.ReleaseGlobal(context.Background(), opened)
	if err != nil {
		t.Fatal("observation not released after the post-read bracket", err)
	}
	binding, err := verifier.GlobalObservation(o)
	want := risk.VelocityGlobalObservationBinding{Cascade: cascade, Tenant: lb.Tenant, Namespace: lb.Namespace, Epoch: lb.Epoch, ObservedAt: primary}
	if err != nil || binding != want {
		t.Fatal("observation does not attest the chain scope and primary time", err, binding)
	}

	// Another graph's verifier, a zero verifier and a zero observation refuse.
	_, _, _, foreign := risk.NewVelocityRecoveryAuthorities()
	for name, read := range map[string]func() (risk.VelocityGlobalObservationBinding, error){
		"foreign verifier": func() (risk.VelocityGlobalObservationBinding, error) { return foreign.GlobalObservation(o) },
		"zero verifier": func() (risk.VelocityGlobalObservationBinding, error) {
			return risk.VelocityNativeVerifier{}.GlobalObservation(o)
		},
		"zero observation": func() (risk.VelocityGlobalObservationBinding, error) {
			return verifier.GlobalObservation(risk.VelocityGlobalObservation{})
		},
	} {
		if got, err := read(); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || got != (risk.VelocityGlobalObservationBinding{}) {
			t.Fatal("observation read outside its native owner", name, err)
		}
	}
	// Another graph's issuer cannot observe this chain.
	_, _, otherNative, _ := risk.NewVelocityRecoveryAuthorities()
	if o, _, err := otherNative.ObserveGlobal(context.Background(), cascade, l, c, p, k, a, h); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservationHandle{}) {
		t.Fatal("foreign native owner observed the chain", err)
	}
	// An invalid cascade, an untimed eligibility and an unavailable primary
	// return no observation.
	if o, _, err := native.ObserveGlobal(context.Background(), "not-a-cascade", l, c, p, k, a, h); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservationHandle{}) {
		t.Fatal("invalid cascade observed", err)
	}
	plain, err := j.AcknowledgeEligibility(context.Background(), l, c, p, k, a, ok)
	if err != nil {
		t.Fatal(err)
	}
	if o, _, err := native.ObserveGlobal(context.Background(), cascade, l, c, p, k, a, plain); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservationHandle{}) {
		t.Fatal("untimed eligibility observed", err)
	}
	// A primary lost between the read and the release seals nothing.
	late, _, err := native.ObserveGlobal(context.Background(), cascade, l, c, p, k, a, h)
	if err != nil {
		t.Fatal(err)
	}
	healthy = false
	if o, err := native.ReleaseGlobal(context.Background(), late); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || o != (risk.VelocityGlobalObservation{}) {
		t.Fatal("observation released after the primary was lost", err)
	}
	if o, _, err := native.ObserveGlobal(context.Background(), cascade, l, c, p, k, a, h); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || o != (risk.VelocityGlobalObservationHandle{}) {
		t.Fatal("unavailable primary observed", err)
	}
	if o, _, err := (risk.VelocityNativeIssuer{}).ObserveGlobal(context.Background(), cascade, l, c, p, k, a, h); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || o != (risk.VelocityGlobalObservationHandle{}) {
		t.Fatal("zero issuer observed", err)
	}
	// Formatting and serialization are redacted.
	if s := fmt.Sprintf("%v %+v", o, o); s != "risk.velocityRecovery(redacted) risk.velocityRecovery(redacted)" {
		t.Fatal("observation formatting not redacted", s)
	}
	if _, err := json.Marshal(o); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("observation serialized", err)
	}
	if s := fmt.Sprintf("%v", opened); s != "risk.velocityRecovery(redacted)" {
		t.Fatal("handle formatting not redacted", s)
	}
	if _, err := json.Marshal(opened); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("handle serialized", err)
	}
}
