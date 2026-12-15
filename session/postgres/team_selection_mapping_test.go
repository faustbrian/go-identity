package postgres

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func teamSelectionMappingCommand(t *testing.T, source session.Session, clear bool) session.TeamSelectionCommand {
	t.Helper()
	spec, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	binding := revokeBinding()
	op := session.TeamSelectionOperation()
	binding.TenantID, binding.UserID, binding.ActorID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID)
	binding.ActorKind, binding.RecordID = authorization.SubjectUser, spec.SessionID
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	selection := session.ActiveTeamSelection{
		TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
		OrganizationID: "org-a", TeamID: "AAAAAAAAAAAAAAAAAAAAAQ",
	}
	if clear {
		selection.OrganizationID, selection.TeamID = "", ""
	}
	command, err := session.NewTeamSelectionCommand(binding, source, selection)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestTeamSelectionMappingPreservesOriginalSelectClearAndPreferenceVersion(t *testing.T) {
	for _, profile := range []struct {
		name   string
		source session.Session
	}{
		{"verified", csrfSessionFixture(t)},
		{"continued password", continuedRecordFixture(t, true)},
		{"OTP", otpRecordFixture(t, true)},
		{"magic link", magicLinkRecordFixture(t, true)},
		{"trusted device", trustedDeviceRecordFixture(t, true)},
	} {
		t.Run(profile.name, func(t *testing.T) {
			for _, clear := range []bool{false, true} {
				command := teamSelectionMappingCommand(t, profile.source, clear)
				want, _ := command.Bindings()
				spec, _ := profile.source.Bindings()
				until := spec.LastActivityAt.Add(time.Second).UTC().Truncate(time.Microsecond)
				for _, version := range []uint64{0, 7, math.MaxUint64 - 1} {
					fields, err := TeamSelectionFields(command, until, version)
					if err != nil {
						t.Fatal(err)
					}
					originalFields, _ := OriginalSessionFields(profile.source)
					if len(fields) != len(originalFields)+4 {
						t.Fatal("mapping did not retain the complete source and four preference fields")
					}
					// Other organization-owned intent can share the protected command.
					fields = append(fields, identity.FeatureField{Name: "organization.member-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 9}})
					slices.Reverse(fields)
					restored, deadline, expectedVersion, err := TeamSelectionFromFields(want.Binding, fields)
					if err != nil || deadline != until || expectedVersion != version {
						t.Fatal("mapping changed original exclusive admission or preference CAS", err)
					}
					got, err := restored.Bindings()
					if err != nil || got.Binding != want.Binding || got.Selection != want.Selection {
						t.Fatal("mapping changed exact session scope or select/clear intent", err)
					}
					before, _, err := encodeRecord(want.Source)
					if err != nil {
						t.Fatal(err)
					}
					after, _, err := encodeRecord(got.Source)
					if err != nil || !bytes.Equal(before, after) {
						t.Fatal("mapping changed original generation, authentication, lifetime, authority or CSRF commitments", err)
					}
				}
			}
		})
	}
}

func TestTeamSelectionMappingRejectsInvalidDeadlinesAndTerminalPreferenceVersion(t *testing.T) {
	source := csrfSessionFixture(t)
	command := teamSelectionMappingCommand(t, source, false)
	spec, _ := source.Bindings()
	lifetime, err := source.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	until := spec.LastActivityAt.Add(time.Second).UTC().Truncate(time.Microsecond)
	for _, bad := range []time.Time{{}, spec.LastActivityAt, spec.LastActivityAt.Add(-time.Second).Truncate(time.Microsecond), until.Add(time.Nanosecond), lifetime.ExpiresAt.Add(time.Microsecond).Truncate(time.Microsecond)} {
		if fields, err := TeamSelectionFields(command, bad, 0); !errors.Is(err, session.ErrInvalidSessionCommand) || fields != nil {
			t.Fatal("invalid original admission deadline was mapped", err)
		}
	}
	for _, version := range []uint64{0, math.MaxUint64 - 1} {
		if _, err := TeamSelectionFields(command, lifetime.ExpiresAt.Truncate(time.Microsecond), version); err != nil {
			t.Fatal("bounded deadline or advanceable preference version rejected", err)
		}
	}
	if fields, err := TeamSelectionFields(command, until, math.MaxUint64); !errors.Is(err, session.ErrInvalidSessionCommand) || fields != nil {
		t.Fatal("terminal preference version allowed receipt overflow", err)
	}
	if fields, err := TeamSelectionFields(session.TeamSelectionCommand{}, until, 0); !errors.Is(err, session.ErrInvalidSessionCommand) || fields != nil {
		t.Fatal("zero structural command was mapped", err)
	}
}

func TestTeamSelectionMappingRejectsIncompleteOrInvalidFields(t *testing.T) {
	command := teamSelectionMappingCommand(t, csrfSessionFixture(t), false)
	spec, _ := command.Bindings()
	source, _ := spec.Source.Bindings()
	until := source.LastActivityAt.Add(time.Second).UTC().Truncate(time.Microsecond)
	fields, err := TeamSelectionFields(command, until, 7)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(fields []identity.FeatureField, name string, value identity.FeatureValue) []identity.FeatureField {
		for i := range fields {
			if fields[i].Name == name {
				fields[i].Value = value
				return fields
			}
		}
		t.Fatal("fixture did not contain", name)
		return nil
	}
	for name, adjust := range map[string]func([]identity.FeatureField) []identity.FeatureField{
		"missing source": func(v []identity.FeatureField) []identity.FeatureField { return v[1:] },
		"duplicate":      func(v []identity.FeatureField) []identity.FeatureField { return append(v, v[len(v)-1]) },
		"unknown owned": func(v []identity.FeatureField) []identity.FeatureField {
			return append(v, identity.FeatureField{Name: teamSelectionPrefix + "permission", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
		},
		"incomplete clear organization": func(v []identity.FeatureField) []identity.FeatureField {
			return replace(v, teamSelectionPrefix+"organization-id", identity.FeatureValue{Kind: identity.FeatureText})
		},
		"incomplete clear team": func(v []identity.FeatureField) []identity.FeatureField {
			return replace(v, teamSelectionPrefix+"team-id", identity.FeatureValue{Kind: identity.FeatureText})
		},
		"inactive scalar": func(v []identity.FeatureField) []identity.FeatureField {
			return replace(v, teamSelectionPrefix+"expected-version", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7, Bool: true})
		},
		"terminal version": func(v []identity.FeatureField) []identity.FeatureField {
			return replace(v, teamSelectionPrefix+"expected-version", identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: math.MaxUint64})
		},
		"expired original admission": func(v []identity.FeatureField) []identity.FeatureField {
			return replace(v, teamSelectionPrefix+"valid-until", identity.FeatureValue{Kind: identity.FeatureTime, Time: source.LastActivityAt.Add(-time.Second).Truncate(time.Microsecond)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := adjust(slices.Clone(fields))
			got, deadline, version, err := TeamSelectionFromFields(spec.Binding, candidate)
			if !errors.Is(err, session.ErrInvalidSessionCommand) || got != (session.TeamSelectionCommand{}) || !deadline.IsZero() || version != 0 {
				t.Fatal("invalid fields retained structural intent, deadline or preference version", err)
			}
		})
	}
	for _, name := range []string{"organization-id", "team-id", "valid-until", "expected-version"} {
		for _, missing := range []bool{false, true} {
			candidate := slices.Clone(fields)
			for i := range candidate {
				if candidate[i].Name != teamSelectionPrefix+name {
					continue
				}
				if missing {
					candidate = append(candidate[:i:i], candidate[i+1:]...)
				} else {
					candidate[i].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
				}
				break
			}
			if _, _, _, err := TeamSelectionFromFields(spec.Binding, candidate); !errors.Is(err, session.ErrInvalidSessionCommand) {
				t.Fatal("missing or wrong-kind selection member accepted", name, err)
			}
		}
	}
	for _, adjust := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		func(b *identity.CommandBinding) { b.UserID = "other-user" },
		func(b *identity.CommandBinding) { b.ActorID = "other-actor" },
		func(b *identity.CommandBinding) { b.RecordID = "other-session" },
		func(b *identity.CommandBinding) { b.OperationID = session.OrganizationSelectionOperation().OperationID },
	} {
		binding := spec.Binding
		adjust(&binding)
		if _, _, _, err := TeamSelectionFromFields(binding, fields); !errors.Is(err, session.ErrInvalidSessionCommand) {
			t.Fatal("mapping accepted a different tenant, human, record or operation", err)
		}
	}
}
