package postgres

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// AnonymousUpgradeProfileConfig is trusted composition for the single selected
// KeepSource profile.display_name effect. SourceField names an admitted public,
// system-owned string attribute; TargetSchema selects the target's existing
// complete attribute document. It never selects identifiers or credentials.
type AnonymousUpgradeProfileConfig struct {
	SourceSchema ProfileSchemaRef
	SourceField  string
	TargetSchema ProfileSchemaRef
}

// AnonymousUpgradeProfileIntent binds original command, source/target core user
// versions, configuration and source-name commitment. It contains no supplied
// replacement name and grants no authority. Read constructs it from the primary;
// Apply derives the actual value again inside the original protected Work.
type AnonymousUpgradeProfileIntent struct {
	Binding                      identity.CommandBinding
	SourceVersion, TargetVersion uint64
	Configuration, NameDigest    [32]byte
}

// AnonymousUpgradeProfileContributor is the opt-in native typed-plan owner. Its
// pure bounded method must select true only for the original approved
// KeepSource profile.display_name decision and return its exact retained intent.
// False means no display-name transfer. Existing native contributors need not
// implement this interface; default KeepTarget retains its original behavior.
type AnonymousUpgradeProfileContributor interface {
	AnonymousUpgradeContributor
	AnonymousUpgradeProfile(identity.Command) (AnonymousUpgradeProfileIntent, bool, error)
}

// AnonymousUpgradeProfileDomain reuses the exact enlisted Repository's profile
// mutation storage. It owns no transaction, command, journal, callback or pool.
// Configuration is immutable; independent Work calls may run concurrently.
type AnonymousUpgradeProfileDomain struct {
	repository     *Repository
	source, target registeredSchema
	sourceField    string
	configuration  [32]byte
}

func invalidAnonymousUpgradeProfile() error {
	return identity.InvalidInputError{Field: "anonymous_upgrade_profile"}
}

// NewAnonymousUpgradeProfileDomain selects registered storage schemas without IO.
// The source field must be an output-readable public system string. Target
// mutation retains the existing complete-document policy and expected-version
// CAS; native target authentication and explicit typed merge policy remain
// mandatory. Install the existing profile schema before selecting this effect.
func NewAnonymousUpgradeProfileDomain(r *Repository, c AnonymousUpgradeProfileConfig) (*AnonymousUpgradeProfileDomain, error) {
	if r == nil || r.pool == nil || r.read == nil {
		return nil, invalidAnonymousUpgradeProfile()
	}
	source, sourceOK := r.attributeSchemas[schemaKey{c.SourceSchema.ID, c.SourceSchema.Version}]
	target, targetOK := r.attributeSchemas[schemaKey{c.TargetSchema.ID, c.TargetSchema.Version}]
	if !sourceOK || !targetOK || !anonymousUpgradeDisplayField(source.schema, c.SourceField) {
		return nil, invalidAnonymousUpgradeProfile()
	}
	configuration := sha256.Sum256(cborArray([][]byte{cborText("identity-anonymous-profile-config-v1"), cborBytes(source.definition), cborText(c.SourceField), cborBytes(target.definition)}))
	return &AnonymousUpgradeProfileDomain{repository: r, source: source, target: target, sourceField: strings.Clone(c.SourceField), configuration: configuration}, nil
}

func anonymousUpgradeDisplayField(schema identity.AttributeSchema, name string) bool {
	for _, field := range schema.Fields {
		if field.Name == name {
			return field.Kind == identity.AttributeString && field.Cardinality == identity.CardinalityScalar && field.WriteAuthorization == identity.FieldWriteSystem && field.Sensitivity == identity.SensitivityPublic && (field.OutputPermission == identity.FieldRead || field.OutputPermission == identity.FieldReadWrite)
		}
	}
	return false
}

func anonymousUpgradeSourceName(schema identity.AttributeSchema, field string, source identity.ProfileRecord) (string, error) {
	if source.User.Status != identity.StatusActive || !anonymousUpgradeDisplayField(schema, field) {
		return "", invalidAnonymousUpgradeProfile()
	}
	for _, value := range source.Profile.AdditionalFields {
		if value.Name != field {
			continue
		}
		name := value.Value.Scalar.String
		// Match anonymous.Config's display-only 1..64-codepoint policy. Copy
		// admitted bytes exactly rather than normalizing or substituting input.
		if value.Value.Kind != identity.AttributeString || value.Value.Scalar.Kind != identity.AttributeString || len(name) == 0 || len(name) > 256 || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 || strings.TrimSpace(name) == "" {
			return "", invalidAnonymousUpgradeProfile()
		}
		for _, r := range name {
			if r < 0x20 || r >= 0x7f && r <= 0x9f {
				return "", invalidAnonymousUpgradeProfile()
			}
		}
		return name, nil
	}
	return "", invalidAnonymousUpgradeProfile()
}

func anonymousUpgradeNameDigest(name string) [32]byte {
	return sha256.Sum256(append([]byte("identity-anonymous-profile-name-v1\x00"), []byte(name)...))
}

// AnonymousUpgradeProfileFields commits the selected display-name decision and
// original optimistic scope before command fingerprinting. Structural mapping
// performs no IO, authentication, mutation or arbitrary value merge.
func AnonymousUpgradeProfileFields(i AnonymousUpgradeProfileIntent) ([]identity.FeatureField, error) {
	b := i.Binding
	if b.ValidateFor(anonymousUpgradeOperation()) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.RecordID == string(b.UserID) || i.SourceVersion == 0 || i.SourceVersion == ^uint64(0) || i.TargetVersion == 0 || i.TargetVersion == ^uint64(0) || i.Configuration == ([32]byte{}) || i.NameDigest == ([32]byte{}) {
		return nil, invalidAnonymousUpgradeProfile()
	}
	if _, err := identity.ParseSubjectID(b.RecordID); err != nil {
		return nil, invalidAnonymousUpgradeProfile()
	}
	return []identity.FeatureField{
		{Name: "anonymous.profile.selection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "profile.display_name:keep_source"}},
		{Name: "anonymous.profile.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: i.SourceVersion}},
		{Name: "anonymous.profile.target-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: i.TargetVersion}},
		{Name: "anonymous.profile.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), i.Configuration[:]...)}},
		{Name: "anonymous.profile.name", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), i.NameDigest[:]...)}},
	}, nil
}

func validateAnonymousUpgradeProfileCommand(command identity.Command, i AnonymousUpgradeProfileIntent) error {
	spec, ok := command.Feature()
	fields, err := AnonymousUpgradeProfileFields(i)
	if err != nil || !ok || spec.Binding != i.Binding || spec.Operation != anonymousUpgradeOperation() {
		return invalidAnonymousUpgradeProfile()
	}
	matched := 0
	for _, actual := range spec.Fields {
		if !strings.HasPrefix(actual.Name, "anonymous.profile.") {
			continue
		}
		found := false
		for _, wanted := range fields {
			if actual.Name == wanted.Name {
				a, ea := encodeFeatureValue(actual.Value)
				b, eb := encodeFeatureValue(wanted.Value)
				found = ea == nil && eb == nil && bytes.Equal(a, b)
				break
			}
		}
		if !found {
			return invalidAnonymousUpgradeProfile()
		}
		matched++
	}
	if matched != len(fields) {
		return invalidAnonymousUpgradeProfile()
	}
	return nil
}

func anonymousUpgradeProfileSelection(p AnonymousUpgradeContributor, command identity.Command) (AnonymousUpgradeProfileIntent, bool, error) {
	var i AnonymousUpgradeProfileIntent
	spec, feature := command.Feature()
	claimed := false
	for _, field := range spec.Fields {
		claimed = claimed || strings.HasPrefix(field.Name, "anonymous.profile.")
	}
	selected, ok := p.(AnonymousUpgradeProfileContributor)
	if !ok {
		if claimed {
			return i, false, invalidAnonymousUpgradeProfile()
		}
		return i, false, nil
	}
	i, required, err := selected.AnonymousUpgradeProfile(command)
	if err != nil || !feature || required && validateAnonymousUpgradeProfileCommand(command, i) != nil || !required && (claimed || i != (AnonymousUpgradeProfileIntent{})) {
		return AnonymousUpgradeProfileIntent{}, false, invalidAnonymousUpgradeProfile()
	}
	return i, required, nil
}

func (AnonymousUpgradeProfileIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AnonymousUpgradeProfileIntent(redacted)"))
}
func (AnonymousUpgradeProfileIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidAnonymousUpgradeProfile()
}
func (AnonymousUpgradeProfileIntent) MarshalText() ([]byte, error) {
	return nil, invalidAnonymousUpgradeProfile()
}
func (AnonymousUpgradeProfileDomain) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AnonymousUpgradeProfileDomain(redacted)"))
}
func (AnonymousUpgradeProfileDomain) MarshalJSON() ([]byte, error) {
	return nil, invalidAnonymousUpgradeProfile()
}
func (AnonymousUpgradeProfileDomain) MarshalText() ([]byte, error) {
	return nil, invalidAnonymousUpgradeProfile()
}
