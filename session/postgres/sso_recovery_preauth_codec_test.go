package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func testSSORecoveryPreAuth(t testing.TB) session.PreAuthTransaction {
	t.Helper()
	base, err := testPreAuth(t, time.Date(2026, 11, 28, 0, 0, 0, 123456789, time.UTC)).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	base.Binding.Intent.Action = session.SSORecoveryPreAuthAction
	base.Binding.Intent.Purpose = session.PreAuthSSORecovery
	base.Binding.Intent.Remember = session.RememberPolicy{}
	base.Binding.Intent.CallbackURL = ""
	base.Binding.Intent.PolicyVersion = 9
	record, err := session.NewSSORecoveryPreAuthTransaction(session.SSORecoveryPreAuthTransactionSpec{
		Transaction: base,
		Scope:       session.SSORecoveryPreAuthScope{OrganizationID: "AwMDAwMDAwMDAwMDAwMDAw", RecipientID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyVersion: 7, CapabilityID: "BQUFBQUFBQUFBQUFBQUFBQ"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func ssoRecoveryIssueBinding(t testing.TB, record session.PreAuthTransaction) identity.CommandBinding {
	t.Helper()
	s, err := record.SSORecoveryBindings()
	if err != nil {
		t.Fatal(err)
	}
	b := s.Transaction.Binding
	op := preAuthIssueOperation()
	return identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: b.Intent.TenantID,
		AnonymousFlowID: string(b.ID), ActorID: "login-service", ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, RecordID: string(b.ID), PolicyID: b.Intent.PolicyID, PolicyVersion: b.Intent.PolicyVersion,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "sso-recovery-initiation"}
}

func TestSSORecoveryPreAuthCanonicalDurableRoundTrip(t *testing.T) {
	original := testSSORecoveryPreAuth(t)
	want, _ := original.SSORecoveryBindings()
	payload, err := encodePreAuth(original)
	if err != nil || !bytes.Contains(payload, []byte(`"Schema":3`)) || !bytes.Contains(payload, []byte(`"SSORecovery":`)) {
		t.Fatal("explicit recovery profile did not receive its canonical durable encoding", err)
	}
	restored, err := decodePreAuth(payload)
	if err != nil {
		t.Fatal("canonical recovery record could not be restored", err)
	}
	got, err := restored.SSORecoveryBindings()
	if err != nil || got != want {
		t.Fatal("durable recovery round-trip changed scope, cookie or original timeline", err)
	}
	if _, err := restored.Bindings(); err == nil {
		t.Fatal("durable recovery record became ordinary preauthentication")
	}
	if _, err := restored.ProviderBindings(); err == nil {
		t.Fatal("durable recovery record became provider preauthentication")
	}
	for name, bad := range map[string][]byte{
		"legacy schema":     bytes.Replace(payload, []byte(`"Schema":3`), []byte(`"Schema":1`), 1),
		"provider schema":   bytes.Replace(payload, []byte(`"Schema":3`), []byte(`"Schema":2`), 1),
		"missing recovery":  bytes.Replace(payload, []byte(`"SSORecovery":`), []byte(`"UnknownRecovery":`), 1),
		"omitted recipient": bytes.Replace(payload, []byte(`"RecipientID":`), []byte(`"UnknownRecipient":`), 1),
		"zero policy":       bytes.Replace(payload, []byte(`"PolicyVersion":7`), []byte(`"PolicyVersion":0`), 1),
		"mixed provider":    bytes.Replace(payload, []byte(`"SSORecovery":`), []byte(`"Provider":{"ID":"provider","ClientID":"client","Version":1,"Mode":1},"SSORecovery":`), 1),
		"unknown field":     append(append(bytes.Clone(payload[:len(payload)-1]), []byte(`,"Unknown":true`)...), '}'),
		"trailing bytes":    append(bytes.Clone(payload), ' '),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(payload, bad) {
				t.Fatal("corruption fixture did not change original bytes")
			}
			if _, err := decodePreAuth(bad); !errors.Is(err, ErrInvalidRecord) {
				t.Fatal("corrupt recovery storage returned original custody", err)
			}
		})
	}
}

func TestSSORecoveryPreAuthLeavesLegacyDurableBytesUnchanged(t *testing.T) {
	legacy := testPreAuth(t, time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC))
	payload, err := encodePreAuth(legacy)
	if err != nil || bytes.Contains(payload, []byte("SSORecovery")) || !bytes.Contains(payload, []byte(`"Schema":1`)) {
		t.Fatal("legacy preauthentication gained recovery storage", err)
	}
	restored, err := decodePreAuth(payload)
	if err != nil {
		t.Fatal(err)
	}
	again, err := encodePreAuth(restored)
	if err != nil || !bytes.Equal(payload, again) {
		t.Fatal("legacy durable bytes changed during round-trip", err)
	}
	if _, err := restored.SSORecoveryBindings(); err == nil {
		t.Fatal("legacy preauthentication became SSO recovery custody")
	}
}

func TestSSORecoveryPreAuthCommandPreservesExactRecoveryScope(t *testing.T) {
	record := testSSORecoveryPreAuth(t)
	binding := ssoRecoveryIssueBinding(t, record)
	command, err := mapPreAuthIssue(binding, record)
	if err != nil {
		t.Fatal("recovery issuance could not enter native command mapping", err)
	}
	gotBinding, restored, err := nativePreAuthIssue(command)
	got, scopeErr := restored.SSORecoveryBindings()
	want, _ := record.SSORecoveryBindings()
	if err != nil || scopeErr != nil || gotBinding != binding || got != want {
		t.Fatal("native command changed recovery scope or original transaction", err, scopeErr)
	}
	projection, _ := command.Feature()
	for _, field := range projection.Fields {
		t.Run("missing "+field.Name, func(t *testing.T) {
			altered, _ := command.Feature()
			for i := range altered.Fields {
				if altered.Fields[i].Name == field.Name {
					altered.Fields = append(altered.Fields[:i], altered.Fields[i+1:]...)
					break
				}
			}
			missing, err := identity.NewFeatureCommand(altered)
			if err == nil {
				if _, _, err := nativePreAuthIssue(missing); err == nil {
					t.Fatal("incomplete recovery command returned custody")
				}
			}
		})
	}
	for _, tc := range []struct {
		name  string
		value identity.FeatureValue
	}{
		{"flow.sso-recovery.organization", identity.FeatureValue{Kind: identity.FeatureText}},
		{"flow.sso-recovery.recipient", identity.FeatureValue{Kind: identity.FeatureText}},
		{"flow.sso-recovery.policy-version", identity.FeatureValue{Kind: identity.FeatureUint64}},
		{"flow.sso-recovery.capability", identity.FeatureValue{Kind: identity.FeatureText}},
		{"flow.purpose", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(session.PreAuthPhonePasswordRecovery)}},
		{"flow.action", identity.FeatureValue{Kind: identity.FeatureText, Text: "identity.password.signin"}},
		{"flow.sso-recovery.unknown", identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}},
		{"flow.provider.id", identity.FeatureValue{Kind: identity.FeatureText, Text: "foreign-provider"}},
	} {
		t.Run("substituted "+tc.name, func(t *testing.T) {
			altered, _ := command.Feature()
			found := false
			for i := range altered.Fields {
				if altered.Fields[i].Name == tc.name {
					altered.Fields[i].Value = tc.value
					found = true
				}
			}
			if !found {
				altered.Fields = append(altered.Fields, identity.FeatureField{Name: tc.name, Value: tc.value})
			}
			changed, err := identity.NewFeatureCommand(altered)
			if err == nil {
				if _, _, err := nativePreAuthIssue(changed); err == nil {
					t.Fatal("substituted recovery command returned custody")
				}
			}
		})
	}
	foreign := binding
	foreign.TenantID = "foreign-tenant"
	if _, err := mapPreAuthIssue(foreign, record); err == nil {
		t.Fatal("recovery record was rebound to a foreign tenant")
	}
}
