package postgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func testTransferPreAuth(t *testing.T) session.PreAuthTransaction {
	t.Helper()
	spec, err := testPreAuth(t, time.Date(2026, 12, 2, 0, 0, 0, 123456789, time.UTC)).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.Intent.Action = session.SessionTransferConsumeAction
	spec.Binding.Intent.Origin = "https://transfer-target.test"
	spec.Binding.Intent.CallbackURL = ""
	spec.Binding.Intent.Remember = session.RememberPolicy{}
	spec.Binding.Intent.Purpose = session.PreAuthSessionTransfer
	record, err := session.NewPreAuthTransaction(spec)
	if err != nil {
		t.Fatal("construct exact transfer target", err)
	}
	return record
}

func TestTransferPreAuthRecordPreservesExactTargetAndPurpose(t *testing.T) {
	record := testTransferPreAuth(t)
	want, _ := record.Bindings()
	payload, err := encodePreAuth(record)
	if err != nil {
		t.Fatal("encode transfer target without Remember", err)
	}
	if !bytes.Contains(payload, []byte(`"Schema":1`)) || bytes.Contains(payload, []byte(`"Remember"`)) {
		t.Fatal("transfer target changed native schema or gained Remember")
	}
	restored, err := decodePreAuth(payload)
	got, bindingErr := restored.Bindings()
	if err != nil || bindingErr != nil || got != want {
		t.Fatal("native record lost exact transfer intent, digest or timeline", err, bindingErr)
	}
	again, err := encodePreAuth(restored)
	if err != nil || !bytes.Equal(payload, again) {
		t.Fatal("native transfer record lost canonical encoding", err)
	}
	for name, alter := range map[string]func(*storedPreAuth){
		"login purpose":    func(s *storedPreAuth) { s.Purpose = session.PreAuthSessionIssuance },
		"recovery purpose": func(s *storedPreAuth) { s.Purpose = session.PreAuthPhonePasswordRecovery },
		"remember policy": func(s *storedPreAuth) {
			s.Remember = session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var changed storedPreAuth
			if err := json.Unmarshal(payload, &changed); err != nil {
				t.Fatal(err)
			}
			alter(&changed)
			bad, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodePreAuth(bad); !errors.Is(err, ErrInvalidRecord) {
				t.Fatal("changed transfer purpose or session choice returned custody", err)
			}
		})
	}
}

func TestTransferPreAuthCommandPreservesExactTargetAndPurpose(t *testing.T) {
	record := testTransferPreAuth(t)
	binding := preAuthIssueBinding(record)
	command, err := mapPreAuthIssue(binding, record)
	if err != nil {
		t.Fatal("map exact native transfer target", err)
	}
	gotBinding, restored, err := nativePreAuthIssue(command)
	want, _ := record.Bindings()
	got, bindingErr := restored.Bindings()
	if err != nil || bindingErr != nil || gotBinding != binding || got != want {
		t.Fatal("native command lost transfer purpose or exact target", err, bindingErr)
	}
	for _, mutation := range []struct {
		name  string
		field string
		value identity.FeatureValue
	}{
		{"login purpose", "flow.purpose", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(session.PreAuthSessionIssuance)}},
		{"recovery purpose", "flow.purpose", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(session.PreAuthPhonePasswordRecovery)}},
		{"unknown purpose", "flow.purpose", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1 << 8}},
		{"remember choice", "remember.choice", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(session.BrowserSession)}},
		{"remember lifetime", "remember.absolute", identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(time.Hour)}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			projection, _ := command.Feature()
			found := false
			for i := range projection.Fields {
				if projection.Fields[i].Name == mutation.field {
					projection.Fields[i].Value = mutation.value
					found = true
				}
			}
			if !found {
				projection.Fields = append(projection.Fields, identity.FeatureField{Name: mutation.field, Value: mutation.value})
			}
			changed, err := identity.NewFeatureCommand(projection)
			if err != nil {
				t.Fatal("mutation did not reach native mapping", err)
			}
			if _, _, err := nativePreAuthIssue(changed); err == nil {
				t.Fatal("changed transfer purpose or Remember admitted")
			}
		})
	}
}
