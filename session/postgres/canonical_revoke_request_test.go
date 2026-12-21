package postgres

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func canonicalRevokeRequestFixture(t *testing.T, csrf bool) (session.RevokeOneRequest, *session.SessionService, IdentifierAdmissionConfig) {
	t.Helper()
	record, _, profile := identifierSessionFixture(t)
	spec, _ := record.Bindings()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	spec.Lookup, _ = token.Digest(key, string(spec.TenantID))
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	var csrfToken session.CSRFToken
	var csrfKey session.CSRFKey
	if csrf {
		record, csrfToken, csrfKey = csrfAdmissionFixture(t, record)
	}
	now := spec.IssuedAt.Add(time.Second)
	reader, err := session.NewSessionService(revokeTestReader{session.SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: issueTestClock{now: now}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	caller, err := reader.Get(context.Background(), session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original synthetic caller admission", err)
	}
	binding := revokeBinding()
	op := session.CanonicalRevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion, binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, spec.SessionID
	command, err := session.NewCanonicalRevokeOneCommand(binding, record, "AgICAgICAgICAgICAgICAg")
	if err != nil {
		t.Fatal(err)
	}
	var request session.RevokeOneRequest
	if csrf {
		request, err = reader.PrepareCanonicalRevokeOneWithCSRF(caller, command, csrfToken, csrfKey)
	} else {
		request, err = reader.PrepareCanonicalRevokeOne(caller, command)
	}
	if err != nil {
		t.Fatal(err)
	}
	return request, reader, profile
}

func canonicalRevokePlan(t *testing.T, request session.RevokeOneRequest, repository *Repository) kernel.CommandPlan {
	t.Helper()
	command, _ := request.Command()
	one, _ := command.CanonicalRevokeOne()
	spec, _ := one.Session.Bindings()
	return kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repository.Descriptor(), Operation: session.CanonicalRevokeOneOperation()}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.revoked.v1", BeforeVersion: spec.Version, AfterVersion: spec.Version + 1, CanonicalEventID: one.EventID}, Audits: []kernel.AuditPlan{{EventType: "identity.session.revoke", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
}

func TestCanonicalRevokeRequestMappingRetainsCompleteCallerTargetAndOriginalEvent(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "cookie-CSRF"}[csrf], func(t *testing.T) {
			request, _, profile := canonicalRevokeRequestFixture(t, csrf)
			mapped, err := MapRevokeOneRequest(request)
			if err != nil {
				t.Fatal("selected opaque request is not mapped", err)
			}
			original, _ := request.Command()
			want, _ := original.CanonicalRevokeOne()
			projection, _ := mapped.Feature()
			target := projection
			target.Fields = nil
			sourceFields := make(map[string]identity.FeatureValue)
			var until string
			var strict bool
			for _, field := range projection.Fields {
				switch {
				case field.Name == "caller.valid-until":
					until = field.Value.Text
				case field.Name == "caller.csrf-required":
					strict = field.Value.Kind == identity.FeatureBool && field.Value.Bool
				case strings.HasPrefix(field.Name, "caller."):
					sourceFields[strings.TrimPrefix(field.Name, "caller.")] = field.Value
				default:
					target.Fields = append(target.Fields, field)
				}
			}
			if until != request.ValidUntil().UTC().Format(storedTimeLayout) || strict != csrf {
				t.Fatal("original caller deadline or CSRF discriminator changed")
			}
			caller, err := mapRevokeSessionRecord(canonicalRevokeOneLegacyBinding(want.Binding), request.Caller())
			if err != nil {
				t.Fatal(err)
			}
			callerProjection, _ := caller.Feature()
			if len(sourceFields) != len(callerProjection.Fields) {
				t.Fatal("complete original caller framing lost")
			}
			for _, field := range callerProjection.Fields {
				if !reflect.DeepEqual(sourceFields[field.Name], field.Value) {
					t.Fatal("original caller field changed")
				}
			}
			targetCommand, err := identity.NewFeatureCommand(target)
			if err != nil {
				t.Fatal(err)
			}
			native, err := nativeCanonicalRevokeOne(targetCommand)
			if err != nil {
				t.Fatal(err)
			}
			got, selected := native.CanonicalRevokeOne()
			if !selected || got.Binding != want.Binding || got.EventID != want.EventID {
				t.Fatal("selected identity changed or downgraded")
			}
			z, _, _ := encodeRecord(got.Session)
			w, _, _ := encodeRecord(want.Session)
			if string(z) != string(w) {
				t.Fatal("complete original source or target changed")
			}
			if _, _, err := nativeRevokeIntent(mapped); err == nil {
				t.Fatal("selected intent entered legacy decoder")
			}
			decoded, source, err := nativeCanonicalRevokeIntent(mapped)
			if err != nil || source == nil || !source.until.Equal(request.ValidUntil()) || source.csrf != csrf {
				t.Fatal("selected source did not strictly reconstruct original custody", err)
			}
			decodedScope, _ := revokeOneCommandScope(decoded)
			callerBytes, _, _ := encodeRecord(source.record)
			originalCallerBytes, _, _ := encodeRecord(request.Caller())
			if decodedScope.binding != want.Binding || decodedScope.eventID != want.EventID || string(callerBytes) != string(originalCallerBytes) {
				t.Fatal("strict decoding changed original event/source")
			}
			repository := &Repository{schema: "session_store", maximumDuration: time.Second, issueAdmission: (*IssueAdmissionConfig)(&profile)}
			if err := repository.ValidateFeatureCommand(mapped, canonicalRevokePlan(t, request, repository)); err != nil {
				t.Fatal("complete selected request plan denied", err)
			}
			for _, mode := range []string{"event", "deadline", "source", "unknown-source", "false-CSRF"} {
				if mode == "false-CSRF" && !csrf {
					continue
				}
				t.Run(mode, func(t *testing.T) {
					bad := projection
					bad.Fields = nil
					for _, field := range projection.Fields {
						if mode == "event" && field.Name == canonicalRevokeOneEventField || mode == "deadline" && field.Name == "caller.valid-until" || mode == "source" && strings.HasPrefix(field.Name, "caller.session.") {
							continue
						}
						if mode == "false-CSRF" && field.Name == "caller.csrf-required" {
							field.Value.Bool = false
						}
						bad.Fields = append(bad.Fields, field)
					}
					if mode == "unknown-source" {
						bad.Fields = append(bad.Fields, identity.FeatureField{Name: "caller.unknown", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
					}
					altered, err := identity.NewFeatureCommand(bad)
					if err == nil && repository.ValidateFeatureCommand(altered, canonicalRevokePlan(t, request, repository)) == nil {
						t.Fatal("partial or downgraded selected request admitted")
					}
				})
			}
			for _, event := range []identity.LifecycleEventID{"", "AwMDAwMDAwMDAwMDAwMDAw"} {
				bad := canonicalRevokePlan(t, request, repository)
				bad.Lifecycle.CanonicalEventID = event
				if repository.ValidateFeatureCommand(mapped, bad) == nil {
					t.Fatal("missing/substituted original event admitted")
				}
			}
			if err := repository.CheckFeatureCommit(context.Background(), kernel.Work{}, mapped); err == nil {
				t.Fatal("selected final check accepted unowned Work")
			}
		})
	}
}

func TestCanonicalRevokeRequestLegacyMappingBytesRemainUnchanged(t *testing.T) {
	request, _ := revokeRequestFixture(t)
	first, err := MapRevokeOneRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	native, _, err := nativeRevokeIntent(first)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := request.Command()
	a, _ := native.RevokeOne()
	b, _ := want.RevokeOne()
	if !reflect.DeepEqual(a, b) {
		t.Fatal("legacy command changed")
	}
	projection, _ := first.Feature()
	for _, field := range projection.Fields {
		if field.Name == canonicalRevokeOneEventField {
			t.Fatal("legacy framing gained a canonical event")
		}
	}
}
