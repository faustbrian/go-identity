package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestSendCaptchaRejectsUnselectedAndMissingToken(t *testing.T) {
	selected := &SendService{owner: &authenticationSendContributor{store: &Contributor{send: &preparedSendProfile{}, sendCaptcha: &SendCaptchaConfig{}}}, coordinator: &kernel.Coordinator{}}
	for _, service := range []*SendService{nil, {}, {owner: &authenticationSendContributor{store: &Contributor{send: &preparedSendProfile{}}}}} {
		if result, err := service.SendWithCaptcha(context.Background(), otp.SendRequest{}, []byte("synthetic")); err == nil || result.CommandID != "" {
			t.Fatal("unselected CAPTCHA send admitted")
		}
	}
	for _, token := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, 8193)} {
		if _, err := selected.SendWithCaptcha(context.Background(), otp.SendRequest{}, token); err == nil {
			t.Fatal("missing or oversized CAPTCHA token admitted")
		}
	}
	if _, err := selected.Send(context.Background(), otp.SendRequest{}); err == nil {
		t.Fatal("ordinary Send bypassed selected CAPTCHA")
	}
	if s, err := NewSendServiceWithCaptcha(nil, SendConfig{}, nil, SendCaptchaConfig{}); s != nil || err == nil {
		t.Fatal("empty CAPTCHA composition admitted")
	}
}

func sendCaptchaCheckpointFixture() *sendCaptchaCheckpoint {
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	return &sendCaptchaCheckpoint{
		Plan: storedSendCaptchaPlan{IssuanceCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", KeyVersion: 1, PolicyVersion: 3, OriginalSignature: [32]byte{1}, EvidenceDigest: [32]byte{2}, Signature: [32]byte{3}, IssuedAt: at, CheckedAt: at.Add(time.Nanosecond), ExpiresAt: at.Add(time.Minute)},
		Fields: []identity.FeatureField{
			{Name: "captcha.issuance-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AQEBAQEBAQEBAQEBAQEBAQ"}},
			{Name: "captcha.use-signature", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{3}}},
		},
	}
}

func TestSendCaptchaOutputIsClosedAndCanonical(t *testing.T) {
	base := []byte("IOAO1-synthetic-admission")
	checkpoint := sendCaptchaCheckpointFixture()
	wire, err := encodeSendCaptchaOutput(base, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	restored, retained, err := decodeSendCaptchaOutput(wire)
	if err != nil || !bytes.Equal(restored, base) || retained == nil || retained.Plan != checkpoint.Plan || len(retained.Fields) != 2 {
		t.Fatal("selected output changed on decode", err)
	}
	if _, _, _, err := decodeAuthenticationSend(wire); err == nil {
		t.Fatal("ordinary owner accepted selected output")
	}
	if _, _, err := decodeSendCaptchaOutput(base); err == nil {
		t.Fatal("selected owner accepted ordinary output")
	}
	if _, err := encodeSendCaptchaOutput(base, nil); err == nil {
		t.Fatal("selected output omitted its checkpoint")
	}
	size := binary.BigEndian.Uint32(wire[5:9])
	stored := wire[9 : 9+size]
	reframe := func(json []byte) []byte {
		out := binary.BigEndian.AppendUint32([]byte("IOAC1"), uint32(len(json)))
		return append(append(out, json...), base...)
	}
	for name, changed := range map[string][]byte{
		"unknown field": reframe(append(bytes.TrimSuffix(stored, []byte("}")), []byte(`,"Extra":1}`)...)),
		"noncanonical":  reframe(append([]byte(" "), stored...)),
		"foreign field": reframe(bytes.Replace(stored, []byte("captcha.use-signature"), []byte("otp.send-risk-input"), 1)),
		"truncated":     wire[:9+size-1],
	} {
		if _, _, err := decodeSendCaptchaOutput(changed); err == nil {
			t.Fatal("changed selected output accepted:", name)
		}
	}
}

func TestSendCaptchaFieldsPartitionByNamespace(t *testing.T) {
	risk := identity.FeatureField{Name: "otp.send-risk-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}}
	captcha := sendCaptchaCheckpointFixture().Fields
	// Canonical command order places captcha.* before otp.*.
	base, fields, err := splitSendCaptchaFields([]identity.FeatureField{captcha[0], risk, captcha[1]})
	if err != nil || len(base) != 1 || base[0].Name != risk.Name || len(fields) != 2 || fields[0].Name != captcha[0].Name || fields[1].Name != captcha[1].Name {
		t.Fatal("namespace partition changed fields", err)
	}
}

func TestSendCaptchaRequiresExplicitQueryPolicy(t *testing.T) {
	admission := kernel.CommandQueryPolicy{PolicyVersion: 9}
	c := SendConfig{RequestKeys: kernel.RequestKeyConfig{Policy: admission}}
	if requireSendCaptchaQueryPolicy(c) == nil {
		t.Fatal("missing query policy accepted")
	}
	foreign := kernel.CommandQueryPolicy{PolicyVersion: 8}
	c.Coordinator.QueryPolicy = &foreign
	if requireSendCaptchaQueryPolicy(c) == nil {
		t.Fatal("query policy of another version accepted")
	}
	query := admission
	c.Coordinator.QueryPolicy = &query
	if err := requireSendCaptchaQueryPolicy(c); err != nil {
		t.Fatal("explicit query policy refused", err)
	}
	other := kernel.CommandQueryPolicy{PolicyVersion: 10}
	c.Coordinator.AdmissionPolicy = &other
	if requireSendCaptchaQueryPolicy(c) == nil {
		t.Fatal("query policy compared to the wrong admission policy")
	}
	if s, err := buildSendService(nil, SendConfig{}, nil, nil, nil, nil, &SendCaptchaConfig{}); s != nil || err == nil {
		t.Fatal("CAPTCHA send composed without explicit policies")
	}
}

func TestSendCaptchaVerdictSeparatesRejectionFromOutage(t *testing.T) {
	cause := errors.New("synthetic")
	var forbidden identity.ForbiddenError
	var unavailable identity.UnavailableError
	var refused kernel.PreparationRefusedError
	if err := (&sendCaptchaVerdict{rejected: true}).classify(cause); !errors.As(err, &forbidden) || !errors.As(err, &refused) {
		t.Fatal("provider rejection was not definite", err)
	}
	for _, v := range []sendCaptchaVerdict{{rejected: true, outage: true}, {outage: true}, {unknown: true}} {
		if err := v.classify(cause); !errors.As(err, &unavailable) {
			t.Fatal("outage or unknown issuance was not retryable", err)
		}
	}
	if err := (&sendCaptchaVerdict{}).classify(cause); err != cause {
		t.Fatal("non-provider failure was reclassified", err)
	}
	// Provider adapters return their error alongside a rejected observation;
	// that is still a definite rejection, while a deadline is an outage.
	if captchaOutage(risk.CaptchaObservation{Outcome: risk.CaptchaRejected}, cause) || captchaOutage(risk.CaptchaObservation{Outcome: risk.CaptchaRejected}, nil) || !captchaOutage(risk.CaptchaObservation{Outcome: risk.CaptchaUnavailable}, nil) || !captchaOutage(risk.CaptchaObservation{Outcome: risk.CaptchaSolved}, context.DeadlineExceeded) {
		t.Fatal("provider answer class misread")
	}
}

func TestSendCaptchaReleaseIsOptInForSelectedAnonymousSends(t *testing.T) {
	selected := &authenticationSendContributor{store: &Contributor{sendCaptcha: &SendCaptchaConfig{}}}
	ordinary := &authenticationSendContributor{store: &Contributor{}}
	for _, op := range []identity.FeatureOperation{issuanceOperation(identity.FeatureSubjectAnonymousFlow), suppressedSendOperation(identity.FeatureSubjectAnonymousFlow)} {
		if !selected.ReleasesRefusedPreparation(op) || ordinary.ReleasesRefusedPreparation(op) {
			t.Fatal("release opt-in did not follow CAPTCHA selection")
		}
	}
	if selected.ReleasesRefusedPreparation(issuanceOperation(identity.FeatureSubjectUser)) {
		t.Fatal("session send opted into release")
	}
}
