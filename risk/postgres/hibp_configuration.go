package postgres

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
)

// HIBPConfigurationChangeConfig selects one existing provisioned native profile
// and the actual current/next immutable Clients. ConfigurationGeneration is the
// expected native provider generation, distinct from aggregate/cache revision.
// The selected profile changes actual MaxCandidateBytes, not only a label.
// Bindings carry no Client handle, current permission or provider observation;
// the host retains concrete Client/dependency lifetime and shutdown ownership.
type HIBPConfigurationChangeConfig struct {
	Profile                 HIBPCacheResetAuthorityConfig
	Current, Next           hibp.ConfigurationBinding
	ConfigurationGeneration uint64
}

// HIBPConfigurationChangeAuthority is the exact configuration mutation participant
// on the existing provisioned HIBP profile. It owns no independent configuration
// store, provider, cache or command journal. Composition is immutable; only
// existing serial-use Work may perform the actual authorized transition.
type HIBPConfigurationChangeAuthority struct {
	profile *HIBPCacheResetAuthority
	config  HIBPConfigurationChangeConfig
}

// NewHIBPConfigurationChangeAuthority validates exact concrete composition
// without IO or native authority. Enrollment/schema must already be installed;
// no traffic path may establish an original Client binding from a request.
func NewHIBPConfigurationChangeAuthority(c HIBPConfigurationChangeConfig) (*HIBPConfigurationChangeAuthority, error) {
	profile, err := NewHIBPCacheResetAuthority(c.Profile)
	if err != nil || !c.Current.Valid() || !c.Next.Valid() || c.Current.Version() != c.Profile.ConfigurationVersion ||
		c.Next.Version() == c.Current.Version() || c.Next.Digest() == c.Current.Digest() || c.Next.MaxCandidateBytes() == c.Current.MaxCandidateBytes() ||
		c.ConfigurationGeneration == 0 || c.ConfigurationGeneration == ^uint64(0) {
		return nil, risk.ErrInvalidPolicy
	}
	return &HIBPConfigurationChangeAuthority{profile: profile, config: c}, nil
}

func (a *HIBPConfigurationChangeAuthority) binding(b identity.CommandBinding) bool {
	if a == nil || b.ValidateFor(identity.HIBPConfigurationChangeOperation()) != nil || b.ActorKind != authorization.SubjectServiceAccount ||
		b.TenantID != a.config.Profile.TenantID || b.RecordID != string(a.config.Profile.ProfileID) || b.PolicyID != a.config.Profile.PolicyID ||
		b.PolicyVersion != a.config.Profile.PolicyVersion || b.CorrelationID != string(b.CommandID) {
		return false
	}
	_, err := identity.ParseSubjectID(string(b.ActorID))
	return err == nil
}

// PrepareChange allocates the independent original event once with exact
// concrete bindings, expected aggregate/native generation and actor epoch.
// This immutable intent is not current permission or a configuration result.
func (a *HIBPConfigurationChangeAuthority) PrepareChange(b identity.CommandBinding, expected, actorEpoch uint64, directory kernel.DirectoryAuthorityAdmission) (identity.Command, error) {
	if !a.binding(b) || expected == 0 || expected == ^uint64(0) || actorEpoch == 0 || !validHIBPDirectory(directory, b.TenantID) {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	current, next := a.config.Current.Digest(), a.config.Next.Digest()
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.HIBPConfigurationChangeOperation(), Binding: b, Fields: append([]identity.FeatureField{
		textField("hibp.before-configuration", a.config.Current.Version()), textField("hibp.configuration", a.config.Next.Version()),
		{Name: "hibp.before-settings", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: current[:]}},
		{Name: "hibp.settings", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: next[:]}},
		uintField("hibp.configuration-generation", a.config.ConfigurationGeneration), uintField("hibp.revision", expected),
		uintField("hibp.actor-epoch", actorEpoch), textField("hibp.event-id", string(event)),
	}, hibpDirectoryFields(directory)...)})
}

func (a *HIBPConfigurationChangeAuthority) decode(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, uint64, error) {
	s, event, epoch, before, _, err := a.decodeDirectory(c)
	return s, event, epoch, before, err
}

func (a *HIBPConfigurationChangeAuthority) decodeDirectory(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, uint64, kernel.DirectoryAuthorityAdmission, error) {
	var directory kernel.DirectoryAuthorityAdmission
	s, ok := c.Feature()
	if !ok || s.Operation != identity.HIBPConfigurationChangeOperation() || !a.binding(s.Binding) || len(s.Fields) != 11 {
		return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
	}
	current, next := a.config.Current.Digest(), a.config.Next.Digest()
	var event identity.LifecycleEventID
	var epoch, before uint64
	for _, field := range s.Fields {
		if handled, valid := decodeHIBPDirectoryField(field, &directory); handled {
			if !valid {
				return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
			}
			continue
		}
		value := field.Value
		valid := false
		switch field.Name {
		case "hibp.before-configuration":
			valid = value.Kind == identity.FeatureText && value.Text == a.config.Current.Version()
		case "hibp.configuration":
			valid = value.Kind == identity.FeatureText && value.Text == a.config.Next.Version()
		case "hibp.before-settings":
			valid = value.Kind == identity.FeatureBytes && bytes.Equal(value.Bytes, current[:])
		case "hibp.settings":
			valid = value.Kind == identity.FeatureBytes && bytes.Equal(value.Bytes, next[:])
		case "hibp.configuration-generation":
			valid = value.Kind == identity.FeatureUint64 && value.Uint64 == a.config.ConfigurationGeneration
		case "hibp.revision":
			valid = value.Kind == identity.FeatureUint64 && value.Uint64 > 0 && value.Uint64 < ^uint64(0)
			before = value.Uint64
		case "hibp.actor-epoch":
			valid = value.Kind == identity.FeatureUint64 && value.Uint64 > 0
			epoch = value.Uint64
		case "hibp.event-id":
			var err error
			event, err = identity.ParseLifecycleEventID(value.Text)
			valid = value.Kind == identity.FeatureText && err == nil && string(event) != string(s.Binding.CommandID)
		}
		if !valid {
			return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
		}
	}
	directory.Query.TenantID = s.Binding.TenantID
	if !validHIBPDirectory(directory, s.Binding.TenantID) {
		return s, "", 0, 0, directory, risk.ErrInvalidEvidenceExecution
	}
	return s, event, epoch, before, directory, nil
}
