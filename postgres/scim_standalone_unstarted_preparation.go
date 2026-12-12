package postgres

import (
	"context"
	"encoding/base64"
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// SCIMStandalonePatchRetirementInput is native preparation custody, not
// execution authority or a command result. An unstarted origin has no journal
// record ID; the owner must authenticate its exact sealed target and profile.
// The consumer owns Ciphertext and must clear it after authenticating the input.
type SCIMStandalonePatchRetirementInput struct {
	Binding    RequestKeyPreparationBinding
	RecordID   string
	Ciphertext []byte
	Profile    [32]byte
	Unstarted  bool
}

// Format withholds original preparation custody from diagnostics.
func (SCIMStandalonePatchRetirementInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SCIMStandalonePatchRetirementInput(redacted)"))
}

// MarshalJSON denies implicit export of original preparation custody.
func (SCIMStandalonePatchRetirementInput) MarshalJSON() ([]byte, error) {
	return nil, invalidRequestKey()
}

const retireSCIMStandaloneUnstartedPreparationSQL = `INSERT INTO identity.identity_command_id_claims
 (command_id,retired,scim_preparation_retired_by) VALUES($1,true,$2) ON CONFLICT DO NOTHING`

// ReadSCIMStandalonePatchPreparationForRetirement selects an exact committed
// original or a genuinely unstarted origin with known immutable provenance.
// Install SCIMStandaloneUnstartedPreparationMigrationSource before selecting
// it. An existing command claim is not unstarted, even if its journal is
// pending, aborted or absent. Older committed inputs keep their legacy profile
// behavior. The owner must first establish the held native removal fences and
// must authenticate the returned ciphertext before erasing it. Only successful
// erasure in the same Work permanently retires the unstarted command identity.
func (w Work) ReadSCIMStandalonePatchPreparationForRetirement(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID, scope SCIMStandalonePatchPreparationScope,
) (SCIMStandalonePatchRetirementInput, error) {
	return w.readSCIMStandalonePatchPreparationForRetirement(ctx, owner, command, original, keys, actor, scope, false)
}

// ReadSCIMStandalonePatchPreparationForRetirementWithPrecondition is the
// opt-in successor to ReadSCIMStandalonePatchPreparationForRetirement. It
// additionally accepts an already aborted native PATCH with known immutable
// provenance and its exact canonical typed precondition receipt. The original
// journal and claim stay terminal; this does not restore HTTP PATCH replay or
// allow pending or other aborted origins. Install the terminal precondition
// preparation migration first. Keep the existing native fences and authenticate
// the returned ciphertext before using the same Work to request erasure.
func (w Work) ReadSCIMStandalonePatchPreparationForRetirementWithPrecondition(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID, scope SCIMStandalonePatchPreparationScope,
) (SCIMStandalonePatchRetirementInput, error) {
	return w.readSCIMStandalonePatchPreparationForRetirement(ctx, owner, command, original, keys, actor, scope, true)
}

func (w Work) readSCIMStandalonePatchPreparationForRetirement(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, original identity.CommandID, keys RequestKeyConfig, actor identity.ActorID, scope SCIMStandalonePatchPreparationScope, allowPrecondition bool,
) (SCIMStandalonePatchRetirementInput, error) {
	var zero SCIMStandalonePatchRetirementInput
	current, err := w.requireSCIMStandalonePreparation(ctx, owner, command, original, true)
	if err != nil {
		return zero, err
	}
	if !matchesSCIMStandalonePreparationScope(command, scope) {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	bound, wire, err := w.lockSCIMStandalonePatchPreparation(ctx, current, original, keys, actor)
	if err != nil {
		return zero, err
	}
	input, err := w.classifySCIMStandalonePatchRetirement(ctx, bound, scope, allowPrecondition)
	if err != nil {
		clear(wire)
		return zero, err
	}
	input.Ciphertext = wire
	w.state.scimStandalonePreparation = &scimStandalonePreparation{original: original, disposition: current.CommandID, unstarted: input.Unstarted}
	return input, nil
}

func (w Work) classifySCIMStandalonePatchRetirement(ctx context.Context, bound RequestKeyPreparationBinding,
	scope SCIMStandalonePatchPreparationScope, allowPrecondition bool,
) (SCIMStandalonePatchRetirementInput, error) {
	var zero SCIMStandalonePatchRetirementInput
	raw, _ := base64.RawURLEncoding.DecodeString(string(bound.Admission.CommandID))
	claimed, err := w.originalSCIMCommandClaimExists(ctx, raw)
	if err != nil {
		return zero, err
	}
	if claimed {
		binding, precondition, err := w.readSCIMStandalonePatchDispositionOrigin(ctx, raw, bound, allowPrecondition)
		if err != nil {
			return zero, err
		}
		bound.PolicyVersion = binding.PolicyVersion
		profile, err := w.readLockedSCIMStandalonePreparationProvenance(ctx, bound, scope)
		if err != nil {
			return zero, err
		}
		if precondition && profile == ([32]byte{}) {
			return zero, w.fail(ctx, identity.ForbiddenError{})
		}
		return SCIMStandalonePatchRetirementInput{Binding: bound, RecordID: binding.RecordID, Profile: profile}, nil
	}
	profile, version, err := w.readLockedSCIMStandalonePreparationMetadata(ctx, bound, scope)
	if err != nil {
		return zero, err
	}
	if version == 0 {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	bound.PolicyVersion = version
	return SCIMStandalonePatchRetirementInput{Binding: bound, Profile: profile, Unstarted: true}, nil
}
