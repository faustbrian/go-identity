package risk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	identity "github.com/faustbrian/go-identity"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEvidenceUseNativeBridgePreservesScopeWithoutAuthority(t *testing.T) {
	now := testContext().Now
	var record EvidenceRecord
	executor := evidenceExecutor{resolve: missingEvidence, execute: func(_ context.Context, issue EvidenceIssue) (EvidenceExecution, error) {
		var err error
		record, err = issue.Materialize(now)
		if err != nil {
			t.Fatal(err)
		}
		return NewEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}}
	config := issuerConfig(t, &now, executor)
	issuer, err := NewPhoneEvidenceIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	original := issuanceRequest()
	if _, err := issuer.Evaluate(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	request := EvidenceUseRequest{CommandID: "AgICAgICAgICAgICAgICAg", Actor: "phone-service", Recovery: original.Recovery, Reference: record.Reference}
	use, err := issuer.PrecheckUse(context.Background(), original, request, record)
	if err != nil {
		t.Fatal(err)
	}
	p := use.Prepared()
	claim, err := config.Keys[0].RestoreUse(p)
	if err != nil || claim.Prepared() != p || claim.Validate(now) != nil {
		t.Fatal("native bridge failed", err)
	}
	rechecked, err := issuer.RecheckUse(original, p, now)
	if err != nil || rechecked.Prepared() != p {
		t.Fatal("current full-scope recheck failed", err)
	}
	if p.Binding.CommandID != original.CommandID || p.ConsumerCommandID != request.CommandID || p.ConsumerActor != request.Actor || p.EvidenceDigest != record.EvidenceDigest || p.ProofDigest != record.ProofDigest || !p.IssuedAt.Equal(record.IssuedAt) || !p.ExpiresAt.Equal(record.ExpiresAt) || !p.CheckedAt.Equal(now) {
		t.Fatal("bridge changed original scope")
	}
	for _, mutate := range []func(*PreparedEvidenceUse){
		func(p *PreparedEvidenceUse) { p.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(p *PreparedEvidenceUse) { p.Binding.Tenant += "x" },
		func(p *PreparedEvidenceUse) { p.Binding.Subject += "x" },
		func(p *PreparedEvidenceUse) { p.Binding.Actor += "x" },
		func(p *PreparedEvidenceUse) { p.Binding.RecoveryOperation = "identity.phone.password-reset-complete" },
		func(p *PreparedEvidenceUse) { p.Binding.Purpose = "phone-password-reset-complete" },
		func(p *PreparedEvidenceUse) { p.Binding.Phase = PhoneResetCompletion },
		func(p *PreparedEvidenceUse) { p.Binding.PolicyVersion++ },
		func(p *PreparedEvidenceUse) { p.Binding.KeyVersion++ },
		func(p *PreparedEvidenceUse) { p.Binding.IntentDigest[0] ^= 1 },
		func(p *PreparedEvidenceUse) { p.ConsumerCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(p *PreparedEvidenceUse) { p.ConsumerActor += "x" },
		func(p *PreparedEvidenceUse) { p.EvidenceDigest[0] ^= 1 },
		func(p *PreparedEvidenceUse) { p.ProofDigest[0] ^= 1 },
		func(p *PreparedEvidenceUse) { p.IssuedAt = p.IssuedAt.Add(-time.Microsecond) },
		func(p *PreparedEvidenceUse) { p.CheckedAt = p.CheckedAt.Add(time.Nanosecond) },
		func(p *PreparedEvidenceUse) { p.ExpiresAt = p.ExpiresAt.Add(time.Microsecond) },
		func(p *PreparedEvidenceUse) { p.Signature[0] ^= 1 },
	} {
		changed := p
		mutate(&changed)
		bad, err := config.Keys[0].RestoreUse(changed)
		if err == nil || bad.Prepared() != (PreparedEvidenceUse{}) {
			t.Fatal("signed scalar changed")
		}
		if bad, err := issuer.RecheckUse(original, changed, now); err == nil || bad.Prepared() != (PreparedEvidenceUse{}) {
			t.Fatal("current recheck accepted tampered projection")
		}
	}
	if use.Prepared() != p {
		t.Fatal("projection aliased original")
	}
	for _, mutate := range []func(*PreparedEvidenceUse){
		func(p *PreparedEvidenceUse) { p.ConsumerCommandID = p.Binding.CommandID },
		func(p *PreparedEvidenceUse) { p.ConsumerCommandID = strings.Repeat("a", 4096) },
		func(p *PreparedEvidenceUse) { p.ConsumerActor = strings.Repeat("a", 4096) },
		func(p *PreparedEvidenceUse) { p.EvidenceDigest = [32]byte{} },
		func(p *PreparedEvidenceUse) { p.ProofDigest = [32]byte{} },
		func(p *PreparedEvidenceUse) {
			p.CheckedAt = p.IssuedAt.Add(-identity.MaximumStampLead - time.Nanosecond)
		},
		func(p *PreparedEvidenceUse) { p.CheckedAt = p.ExpiresAt },
		func(p *PreparedEvidenceUse) { p.CheckedAt = p.CheckedAt.In(time.FixedZone("same-instant", 3600)) },
		func(p *PreparedEvidenceUse) { p.ExpiresAt = p.IssuedAt.Add(evidenceRecordCeiling + time.Microsecond) },
		func(p *PreparedEvidenceUse) { p.IssuedAt = p.IssuedAt.Add(time.Nanosecond) },
	} {
		changed := p
		mutate(&changed)
		// Even a signed out-of-profile declaration must not restore.
		changed.Signature = useEvidenceSignature(config.Keys[0], changed)
		bad, err := config.Keys[0].RestoreUse(changed)
		if err == nil || bad.Prepared() != (PreparedEvidenceUse{}) {
			t.Fatal("signed invalid declaration")
		}
	}
	for _, mutate := range []func(*EvidenceKey){func(k *EvidenceKey) { k.signing[0] ^= 1 }, func(k *EvidenceKey) { k.digest[0] ^= 1 }, func(k *EvidenceKey) { k.version++ }} {
		key := config.Keys[0]
		mutate(&key)
		if _, err := key.RestoreUse(p); err == nil {
			t.Fatal("wrong key pair restored")
		}
	}
	unsigned := p
	unsigned.Signature = [32]byte{}
	if _, err := config.Keys[0].RestoreUse(unsigned); err == nil {
		t.Fatal("unsigned projection")
	}
	foreignDomain := p
	foreignDomain.Signature = evidenceMAC(config.Keys[0].signing, "identity-risk-evidence-prepared-v1", nil)
	if _, err := config.Keys[0].RestoreUse(foreignDomain); err == nil {
		t.Fatal("foreign signature domain")
	}
	for _, value := range []interface {
		MarshalJSON() ([]byte, error)
		MarshalText() ([]byte, error)
	}{p, claim} {
		if _, err := value.MarshalJSON(); !errors.Is(err, ErrSensitiveSerialization) {
			t.Fatal("native metadata serialized")
		}
		if _, err := value.MarshalText(); !errors.Is(err, ErrSensitiveSerialization) {
			t.Fatal("native metadata serialized")
		}
		if strings.Contains(fmt.Sprintf("%#v", value), record.Reference.Reveal()) || strings.Contains(fmt.Sprintf("%+v", value), original.CommandID) {
			t.Fatal("native formatting leaked")
		}
	}
	for _, at := range []time.Time{now.Add(-identity.MaximumStampLead - time.Nanosecond), record.ExpiresAt, record.ExpiresAt.Add(time.Microsecond)} {
		if claim.Validate(at) == nil {
			t.Fatal("claim expanded freshness")
		}
	}
	if claim.Validate(record.ExpiresAt.Add(-time.Microsecond)) != nil {
		t.Fatal("claim shortened interval")
	}
	historical, err := config.Keys[0].RestoreUse(p)
	if err != nil || historical.Prepared() != p || historical.Validate(record.ExpiresAt) == nil {
		t.Fatal("restoration renewed expired claim")
	}
	var zero EvidenceUse
	if zero.Prepared() != (PreparedEvidenceUse{}) {
		t.Fatal("zero minted projection")
	}
	var zeroKey EvidenceKey
	if _, err := zeroKey.RestoreUse(p); err == nil {
		t.Fatal("zero key")
	}
	for _, mutate := range []func(*PhoneEvidenceRequest){
		func(r *PhoneEvidenceRequest) { r.CommandID = p.ConsumerCommandID },
		func(r *PhoneEvidenceRequest) { r.Actor += "x" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.Tenant += "x" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.Subject += "x" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.CanonicalNumber = "+358401234568" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.PreAuthTransaction += "x" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.Attempt += "x" },
		func(r *PhoneEvidenceRequest) { r.Recovery.Binding.PolicyVersion++ },
		func(r *PhoneEvidenceRequest) { r.Recovery.Phase = PhoneResetCompletion },
		func(r *PhoneEvidenceRequest) {
			r.Recovery.Binding.RecoveryOperation = "identity.phone.password-reset-complete"
		},
		func(r *PhoneEvidenceRequest) { r.Subject.Network = "192.0.2.254" },
		func(r *PhoneEvidenceRequest) { r.Subject.Device += "x" },
		func(r *PhoneEvidenceRequest) { r.Subject.IdentifierDigest += "x" },
		func(r *PhoneEvidenceRequest) { r.Subject.User += "x" },
		func(r *PhoneEvidenceRequest) { r.Subject.Session += "x" },
		func(r *PhoneEvidenceRequest) { r.Subject.Actor += "x" },
		func(r *PhoneEvidenceRequest) { r.Subject.Resource += "x" },
	} {
		changed := original
		mutate(&changed)
		if bad, err := issuer.RecheckUse(changed, p, now); err == nil || bad.Prepared() != (PreparedEvidenceUse{}) {
			t.Fatal("full raw scope changed")
		}
	}
	for version := 0; version < 4; version++ {
		other, err := NewPhoneEvidenceIssuer(issuerConfig(t, &now, executor))
		if err != nil {
			t.Fatal(err)
		}
		if version == 0 {
			for name, source := range other.state.evaluation.state.sources {
				source.Version = "v2"
				other.state.evaluation.state.sources[name] = source
			}
		} else {
			other.state.carrier.state.sources[version-1].Version = "v2"
		}
		if _, err := other.RecheckUse(original, p, now); err == nil {
			t.Fatal("current provider configuration drift accepted")
		}
	}
	key, err := NewEvidenceKey(2, bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	rotatedConfig := issuerConfig(t, &now, executor)
	rotatedConfig.Keys = append(rotatedConfig.Keys, key)
	rotated, err := NewPhoneEvidenceIssuer(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rotated.RecheckUse(original, p, now); err != nil || got.Prepared() != p {
		t.Fatal("retained key recheck rejected", err)
	}
	rotatedConfig.Keys = []EvidenceKey{key}
	retired, err := NewPhoneEvidenceIssuer(rotatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retired.RecheckUse(original, p, now); err == nil {
		t.Fatal("retired key recheck accepted")
	}
	for _, at := range []time.Time{time.Time{}, now.Add(-identity.MaximumStampLead - time.Microsecond), now.Add(time.Nanosecond), now.In(time.FixedZone("same", 0)), p.ExpiresAt, p.ExpiresAt.Add(time.Microsecond)} {
		if bad, err := issuer.RecheckUse(original, p, at); err == nil || bad.Prepared() != (PreparedEvidenceUse{}) {
			t.Fatal("primary time boundary expanded")
		}
	}
	if got, err := issuer.RecheckUse(original, p, p.ExpiresAt.Add(-time.Microsecond)); err != nil || got.Prepared() != p {
		t.Fatal("original validity interval shortened", err)
	}
	if _, err := (PhoneEvidenceIssuer{}).RecheckUse(original, p, now); err == nil {
		t.Fatal("zero issuer recheck accepted")
	}
	// Recheck runs inside a caller-owned transaction; even clock callbacks
	// must not execute. These traps cover every configured external boundary.
	issuer.state.clock = func() time.Time { t.Fatal("recheck called clock"); return now }
	issuer.state.evaluation.state.counters.state.clock = func() time.Time { t.Fatal("recheck called counter clock"); return now }
	issuer.state.executor = evidenceExecutor{resolve: func(context.Context, EvidenceIntent) (EvidenceExecution, error) {
		t.Fatal("recheck resolved executor")
		return EvidenceExecution{}, nil
	}, execute: func(context.Context, EvidenceIssue) (EvidenceExecution, error) {
		t.Fatal("recheck executed issuance")
		return EvidenceExecution{}, nil
	}}
	for name, source := range issuer.state.evaluation.state.sources {
		source.Read = func(context.Context, Context) (Signal, error) { t.Fatal("recheck read provider"); return Signal{}, nil }
		issuer.state.evaluation.state.sources[name] = source
	}
	for n := range issuer.state.carrier.state.sources {
		issuer.state.carrier.state.sources[n].Read = func(context.Context, CarrierRequest) (CarrierObservation, error) {
			t.Fatal("recheck read carrier")
			return CarrierObservation{}, nil
		}
	}
	issuer.state.evaluation.state.counters.state.store = counterStoreFunc(func(context.Context, CounterCommand) (CounterResult, error) {
		t.Fatal("recheck mutated counter")
		return CounterResult{}, nil
	})
	issuer.state.evaluation.state.independentFactor = func(context.Context, Context) (bool, error) { t.Fatal("recheck resolved factor"); return false, nil }
	var readers sync.WaitGroup
	for range 16 {
		readers.Go(func() {
			got, err := issuer.RecheckUse(original, p, now)
			if err != nil || got.Prepared() != p {
				t.Error("concurrent recheck changed original proof")
			}
		})
	}
	readers.Wait()
}
