package postgres

import (
	"bytes"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func canonicalRevokeMappingFixture(t testing.TB) (session.Session, identity.CommandBinding, IdentifierAdmissionConfig) {
	t.Helper()
	record, _, profile := identifierSessionFixture(t)
	record = withCSRFState(t, record, 9)
	spec, _ := record.Bindings()
	binding := revokeBinding()
	op := session.CanonicalRevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion, binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, spec.SessionID
	return record, binding, profile
}

func TestCanonicalRevokeOneMappingRetainsExactOriginalEventAndLegacyRecordFraming(t *testing.T) {
	record, binding, _ := canonicalRevokeMappingFixture(t)
	event := identity.LifecycleEventID("AgICAgICAgICAgICAgICAg")
	native, err := session.NewCanonicalRevokeOneCommand(binding, record, event)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := MapCommand(native)
	if err != nil {
		t.Fatal("selected canonical revoke-one is not mapped", err)
	}
	projection, ok := mapped.Feature()
	if !ok || projection.Binding != binding || projection.Operation != session.CanonicalRevokeOneOperation() {
		t.Fatal("selected scope/schema changed")
	}
	legacyBinding := binding
	legacyOperation := session.RevokeOneOperation()
	legacyBinding.OperationID, legacyBinding.SchemaID, legacyBinding.SchemaVersion = legacyOperation.OperationID, legacyOperation.SchemaID, legacyOperation.SchemaVersion
	legacy, err := session.NewRevokeOneCommand(legacyBinding, record)
	if err != nil {
		t.Fatal(err)
	}
	legacyMapped, err := MapCommand(legacy)
	if err != nil {
		t.Fatal(err)
	}
	legacyProjection, _ := legacyMapped.Feature()
	var originalFields []identity.FeatureField
	events := 0
	for _, field := range projection.Fields {
		if field.Name == "lifecycle.event-id" {
			events++
			if field.Value.Kind != identity.FeatureText || field.Value.Text != string(event) {
				t.Fatal("original event identity changed")
			}
		} else {
			originalFields = append(originalFields, field)
		}
	}
	if events != 1 || !reflect.DeepEqual(originalFields, legacyProjection.Fields) {
		t.Fatal("canonical mapping dropped or reframed legacy source fields")
	}
	if _, err := nativeRevokeOne(mapped); err == nil {
		t.Fatal("selected schema silently entered legacy decoder/execution")
	}
	if _, _, err := nativeRevokeIntent(mapped); err == nil {
		t.Fatal("selected schema silently entered caller-admitted legacy execution")
	}
}

func TestCanonicalRevokeOneTargetOnlyMappingCannotReplaceOriginalCallerAdmission(t *testing.T) {
	record, binding, profile := canonicalRevokeMappingFixture(t)
	native, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg")
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := MapCommand(native)
	if err != nil {
		t.Fatal(err)
	}
	repository := &Repository{schema: "session_store", issueAdmission: (*IssueAdmissionConfig)(&profile)}
	spec, _ := record.Bindings()
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repository.Descriptor(), Operation: session.CanonicalRevokeOneOperation()}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: spec.Version, AfterVersion: spec.Version + 1}, Audits: []kernel.AuditPlan{{EventType: "identity.session.revoke", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	plan.Lifecycle.CanonicalEventID = "AgICAgICAgICAgICAgICAg"
	if err := repository.ValidateFeatureCommand(mapped, plan); err == nil {
		t.Fatal("target-only selected command substituted for original caller admission")
	}
}

func TestCanonicalRevokeOneMappingRoundTripRetainsEveryOriginalProfile(t *testing.T) {
	ordinary, _, _ := identifierSessionFixture(t)
	mfa, _, _ := passkeyMFASessionFixture(t)
	for _, profile := range []struct {
		name   string
		source session.Session
	}{
		{"password", ordinary},
		{"CSRF", withCSRFState(t, ordinary, 9)},
		{"OTP", otpRecordFixture(t, true)},
		{"magic-link", magicLinkRecordFixture(t, true)},
		{"MFA", mfa},
		{"trusted-device", trustedDeviceRecordFixture(t, true)},
		{"continued", continuedRecordFixture(t, true)},
	} {
		t.Run(profile.name, func(t *testing.T) {
			// These codec fixtures deliberately use MaxUint64; a revocation target
			// needs a representable successor before entering either command profile.
			profile.source = canonicalRevokeRepresentableFixture(t, profile.source)
			spec, _ := profile.source.Bindings()
			binding := revokeBinding()
			op := session.CanonicalRevokeOneOperation()
			binding.OperationID, binding.SchemaID, binding.SchemaVersion, binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, spec.SessionID
			native, err := session.NewCanonicalRevokeOneCommand(binding, profile.source, "AgICAgICAgICAgICAgICAg")
			if err != nil {
				t.Fatal(err)
			}
			mapped, err := MapCommand(native)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := nativeCanonicalRevokeOne(mapped)
			if err != nil {
				t.Fatal("strict selected reconstruction denied original profile", err)
			}
			projection, ok := restored.CanonicalRevokeOne()
			if !ok || projection.Binding != binding || projection.EventID != "AgICAgICAgICAgICAgICAg" {
				t.Fatal("strict decode changed selected binding/event identity")
			}
			wantSource, _, err := encodeRecord(profile.source)
			if err != nil {
				t.Fatal(err)
			}
			gotSource, _, err := encodeRecord(projection.Session)
			if err != nil || !bytes.Equal(gotSource, wantSource) {
				t.Fatal("original source validity/provenance changed", err)
			}
			replayed, err := MapCommand(restored)
			if err != nil {
				t.Fatal(err)
			}
			first, _ := mapped.Feature()
			second, _ := replayed.Feature()
			if !reflect.DeepEqual(first, second) {
				t.Fatal("exact replay changed shared command intent")
			}
		})
	}
}

func canonicalRevokeRepresentableFixture(t testing.TB, source session.Session) session.Session {
	t.Helper()
	spec, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if spec.Version != ^uint64(0) {
		return source
	}
	spec.Version--
	authority, _ := spec.Authority.Bindings()
	authority.Session.Version = spec.Version
	spec.Authority, err = session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := source.CSRFState().Bindings()
	if err != nil {
		t.Fatal("fixture requires its original synchronizer projection", err)
	}
	csrf.Binding.SessionVersion = spec.Version
	state, err := session.NewCSRFState(csrf)
	if err != nil {
		t.Fatal(err)
	}
	var result session.Session
	switch spec.Authentication.Kind {
	case session.AuthenticationOTP:
		result, err = session.NewSessionWithOTPAndCSRF(spec, source.OTPAuthentication(), state)
	case session.AuthenticationMagicLink:
		result, err = session.NewSessionWithMagicLinkAndCSRF(spec, source.MagicLinkAuthentication(), state)
	case session.AuthenticationTrustedDevice:
		result, err = session.NewSessionWithTrustedDeviceAndCSRF(spec, source.TrustedDeviceAuthentication(), state)
	case session.AuthenticationVerified, session.AuthenticationAnonymous:
		t.Fatal("unexpected terminal-version codec fixture")
	default:
		t.Fatal("unexpected terminal-version codec fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCanonicalRevokeOneMappingBindsChangedEventToExistingIntent(t *testing.T) {
	record, binding, _ := canonicalRevokeMappingFixture(t)
	first, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg")
	if err != nil {
		t.Fatal(err)
	}
	second, err := session.NewCanonicalRevokeOneCommand(binding, record, "AwMDAwMDAwMDAwMDAwMDAw")
	if err != nil {
		t.Fatal(err)
	}
	a, err := MapCommand(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MapCommand(second)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := a.Feature()
	q, _ := b.Feature()
	if p.Binding != q.Binding || p.Operation != q.Operation || len(p.Fields) != len(q.Fields) {
		t.Fatal("event change rewrote unrelated command scope")
	}
	differences := 0
	for i, field := range p.Fields {
		if !reflect.DeepEqual(field, q.Fields[i]) {
			differences++
			if field.Name != "lifecycle.event-id" || q.Fields[i].Name != field.Name {
				t.Fatal("event change rewrote original source")
			}
		}
	}
	if differences != 1 {
		t.Fatal("original event identity missing from stable mapped intent")
	}
	// Feature() is an owned projection, not permission to change retained input.
	for i := range p.Fields {
		if p.Fields[i].Name == "lifecycle.event-id" {
			p.Fields[i].Value.Text = "projection mutation"
		}
		if len(p.Fields[i].Value.Bytes) > 0 {
			p.Fields[i].Value.Bytes[0]++
		}
	}
	restored, err := nativeCanonicalRevokeOne(a)
	if err != nil {
		t.Fatal(err)
	}
	projected, _ := restored.CanonicalRevokeOne()
	if projected.EventID != "AgICAgICAgICAgICAgICAg" {
		t.Fatal("consumer mutation escaped shared command owner")
	}
}

func TestCanonicalRevokeOneMappingStrictDecodeRejectsIncompleteMixedAndForeignIntent(t *testing.T) {
	record, binding, _ := canonicalRevokeMappingFixture(t)
	native, _ := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg")
	mapped, err := MapCommand(native)
	if err != nil {
		t.Fatal(err)
	}
	changeEvent := func(value identity.FeatureValue) func(*identity.FeatureCommandSpec) {
		return func(spec *identity.FeatureCommandSpec) {
			for i := range spec.Fields {
				if spec.Fields[i].Name == "lifecycle.event-id" {
					spec.Fields[i].Value = value
				}
			}
		}
	}
	for _, invalid := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec)
	}{
		{"missing event", func(p *identity.FeatureCommandSpec) {
			for i, f := range p.Fields {
				if f.Name == "lifecycle.event-id" {
					p.Fields = append(p.Fields[:i:i], p.Fields[i+1:]...)
					return
				}
			}
		}},
		{"empty event", changeEvent(identity.FeatureValue{Kind: identity.FeatureText})},
		{"invalid event", changeEvent(identity.FeatureValue{Kind: identity.FeatureText, Text: "bad"})},
		{"zero event", changeEvent(identity.FeatureValue{Kind: identity.FeatureText, Text: "AAAAAAAAAAAAAAAAAAAAAA"})},
		{"command is event", changeEvent(identity.FeatureValue{Kind: identity.FeatureText, Text: string(binding.CommandID)})},
		{"wrong event kind", changeEvent(identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("AgICAgICAgICAgICAgICAg")})},
		{"missing original field", func(p *identity.FeatureCommandSpec) { p.Fields = p.Fields[1:] }},
		{"unknown field", func(p *identity.FeatureCommandSpec) {
			p.Fields = append(p.Fields, identity.FeatureField{Name: "unexpected", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
		}},
		{"caller extension", func(p *identity.FeatureCommandSpec) {
			p.Fields = append(p.Fields, identity.FeatureField{Name: "caller.valid-until", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "2026-10-03T00:01:00Z"}})
		}},
		{"legacy schema", func(p *identity.FeatureCommandSpec) {
			p.Binding = canonicalRevokeOneLegacyBinding(p.Binding)
			p.Operation = session.RevokeOneOperation()
		}},
		{"foreign tenant", func(p *identity.FeatureCommandSpec) { p.Binding.TenantID = "foreign" }},
		{"foreign user", func(p *identity.FeatureCommandSpec) { p.Binding.UserID = "foreign" }},
		{"foreign target", func(p *identity.FeatureCommandSpec) { p.Binding.RecordID = "foreign" }},
		{"duplicate event", func(p *identity.FeatureCommandSpec) {
			p.Fields = append(p.Fields, identity.FeatureField{Name: "lifecycle.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AgICAgICAgICAgICAgICAg"}})
		}},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			projection, _ := mapped.Feature()
			invalid.change(&projection)
			changed, err := identity.NewFeatureCommand(projection)
			if err != nil {
				return
			} // The existing immutable owner also fails closed.
			if _, err := nativeCanonicalRevokeOne(changed); err == nil {
				t.Fatal("strict selected decoder admitted altered/partial framing")
			}
		})
	}
	if _, err := nativeCanonicalRevokeOne(identity.Command{}); err == nil {
		t.Fatal("zero command reconstructed")
	}
}
