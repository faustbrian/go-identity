package postgres

import (
	"bytes"
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestSignupInputDispositionRejectsInvalidComposition(t *testing.T) {
	for _, coordinator := range []*Coordinator{nil, {}, {maximumDuration: time.Minute + time.Nanosecond}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			binding, proof, err := coordinator.QueryDisposedSignupInput(ctx, identity.RecoveryQuery{}, authorization.DecisionContext{}, FeatureRegistration{}, nil)
			if err == nil || binding != (RequestKeyPreparationBinding{}) || proof != nil {
				t.Fatal("an absent original owner or query composition established disposition")
			}
		}
	}
}

func TestSignupInputDispositionDistinguishesIntactAndUnenrolledInput(t *testing.T) {
	c, scope, original := signupInputDispositionTestEvidence(t)
	for _, tc := range []struct {
		name     string
		evidence signupInputDispositionEvidence
		want     bool
	}{
		{"exact admitted disposition", original, true},
		{"intact native input", func() signupInputDispositionEvidence {
			e := original
			e.marker, e.proof, e.ciphertext, e.admitted = nil, nil, true, false
			return e
		}(), false},
		{"unenrolled original input", func() signupInputDispositionEvidence {
			e := original
			e.preparation, e.marker, e.proof, e.admitted = nil, nil, nil, false
			return e
		}(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disposed, err := c.validateSignupInputDispositionEvidence(scope, tc.evidence)
			if err != nil || disposed != tc.want {
				t.Fatal("missing input was conflated with an exact admitted disposition", err)
			}
		})
	}
}

func TestSignupInputDispositionRejectsContradictoryCustody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Coordinator, *RequestKeyScope, *signupInputDispositionEvidence)
	}{
		{"missing intent digest", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.digest = nil }},
		{"invalid key version", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.keyVersion = 0 }},
		{"overflowing key version", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) {
			e.keyVersion = math.MaxUint32 + 1
		}},
		{"lost retained intent key", func(c *Coordinator, _ *RequestKeyScope, _ *signupInputDispositionEvidence) { c.keys.retained = nil }},
		{"foreign namespace", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) {
			e.namespace = bytes.Repeat([]byte{7}, 32)
		}},
		{"missing request scope", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.safe = nil }},
		{"different original actor", func(_ *Coordinator, scope *RequestKeyScope, _ *signupInputDispositionEvidence) {
			scope.ActorID = "other-actor"
		}},
		{"foreign preparation", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) {
			e.preparation = bytes.Repeat([]byte{8}, 32)
		}},
		{"missing preparation", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.preparation = nil }},
		{"short marker", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.marker = []byte{2} }},
		{"unmarked missing input", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.marker = nil }},
		{"marked intact input", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.ciphertext = true }},
		{"missing historical browser proof", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.proof = nil }},
		{"oversized historical browser proof", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) {
			e.proof = make([]byte, maximumSignupDispositionProof+1)
		}},
		{"no exact positive registration and admission", func(_ *Coordinator, _ *RequestKeyScope, e *signupInputDispositionEvidence) { e.admitted = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, scope, evidence := signupInputDispositionTestEvidence(t)
			tc.change(c, &scope, &evidence)
			disposed, err := c.validateSignupInputDispositionEvidence(scope, evidence)
			_, unavailable := errors.AsType[identity.UnavailableError](err)
			if disposed || !unavailable {
				t.Fatal("corrupt disposition custody established success", err)
			}
		})
	}
}

func signupInputDispositionTestEvidence(t *testing.T) (*Coordinator, RequestKeyScope, signupInputDispositionEvidence) {
	t.Helper()
	c := &Coordinator{
		requestKeys: &RequestKeyConfig{Namespace: "signup-input-disposition", lookupKey: func() [32]byte { return [32]byte{3} }},
		keys:        claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}},
	}
	scope := RequestKeyScope{TenantID: "tenant", ActorID: "signup-ingress", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: signupOutputPurpose}
	digest, safe, err := requestIntentFingerprint(scope, nil, 9, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	namespace := c.requestNamespaceIdentity()
	return c, scope, signupInputDispositionEvidence{
		safe: safe, digest: digest[:], keyVersion: 1, preparation: signupInputPreparationIdentity[:], namespace: namespace[:],
		marker: bytes.Repeat([]byte{2}, 16), proof: []byte{3}, admitted: true,
	}
}
