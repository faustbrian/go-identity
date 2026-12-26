package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// PasswordCompromiseCascadeConfig selects reviewed consumer contracts, never
// running adapters or acknowledgements. PolicyVersion shares the tenant
// status-policy namespace; allocate a distinct version for this definition.
type PasswordCompromiseCascadeConfig struct {
	PolicyVersion     uint64
	MaximumDuration   time.Duration
	ConsumerContracts map[string]StatusConsumerContract
}

// PasswordCompromiseCascadePolicy freezes the exact v1 consumer admission
// policy. Zero denies; possession grants no compromise permission.
type PasswordCompromiseCascadePolicy struct {
	policy *identifierRemovalCascadePolicy
}

// Format redacts the frozen policy.
func (PasswordCompromiseCascadePolicy) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PasswordCompromiseCascadePolicy(redacted)"))
}

// PasswordCompromiseCascadeContributor is a password compromise owner that
// selects the cascade policy its commands bind. The kernel admits the cascade
// in the compromise's own commit; an owner without a policy cannot commit.
type PasswordCompromiseCascadeContributor interface {
	CredentialCompromiseContributor
	PasswordCompromiseCascadePolicy() PasswordCompromiseCascadePolicy
}

// NewPasswordCompromiseCascadePolicy retains owned contract fingerprints with
// the bounded retention profile the other identity cascades use.
func NewPasswordCompromiseCascadePolicy(c PasswordCompromiseCascadeConfig) (PasswordCompromiseCascadePolicy, error) {
	p, err := freezeIdentifierCascade(IdentifierRemovalCascadeConfig{
		PolicyVersion: c.PolicyVersion, Reasons: []string{"password-compromise"},
		MaximumDuration: c.MaximumDuration, ConsumerContracts: c.ConsumerContracts,
	}, "identity-password-compromise-policy-v1", identity.PasswordCompromiseConsumers())
	if err != nil {
		return PasswordCompromiseCascadePolicy{}, invalidPasswordCompromiseCascade()
	}
	return PasswordCompromiseCascadePolicy{policy: p}, nil
}

// PasswordCompromiseCascadePolicyField binds the selected consumer contracts,
// retention and policy version to the original compromise command. It holds
// no consumer state or customer data and grants no Work authority.
func PasswordCompromiseCascadePolicyField(p PasswordCompromiseCascadePolicy) (identity.FeatureField, error) {
	if p.policy == nil {
		return identity.FeatureField{}, invalidPasswordCompromiseCascade()
	}
	digest := sha256.Sum256(cborMap(map[string][]byte{
		"profile": cborText("identity-password-compromise-cascade-policy-binding-v1"),
		"version": cborUint(p.policy.config.PolicyVersion),
		"policy":  cborBytes(p.policy.definition),
	}))
	return identity.FeatureField{Name: "password.compromise.cascade-policy", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func passwordCompromiseCascadePolicyMatches(command identity.Command, policy PasswordCompromiseCascadePolicy) bool {
	spec, ok := command.Feature()
	expected, err := PasswordCompromiseCascadePolicyField(policy)
	if !ok || err != nil {
		return false
	}
	for _, field := range spec.Fields {
		if field.Name == expected.Name {
			return field.Value.Kind == expected.Value.Kind && bytes.Equal(field.Value.Bytes, expected.Value.Bytes)
		}
	}
	return false
}

func invalidPasswordCompromiseCascade() error {
	return identity.InvalidInputError{Field: "password_compromise_cascade"}
}

func passwordCompromiseCascadeSelected(op identity.FeatureOperation) bool {
	return op.Owner == "identity/password" && op.OperationID == identity.PasswordCompromiseOperationID
}

// admitPasswordCompromiseCascade is coordinator-only, after the compromise
// mutation and lifecycle staging and before journal terminalization. Every
// failure poisons the same Work. The cascade, its consumers and the event's
// cascade linkage share the compromise's commit; every consumer stays pending.
func admitPasswordCompromiseCascade(ctx context.Context, w Work, command identity.Command, receipt identity.FeatureReceipt, owner FeatureExecutionContributor) (identity.LifecycleCascadeAdmission, error) {
	if err := w.usable(); err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	if ctx == nil {
		return identity.LifecycleCascadeAdmission{}, w.fail(w.state.ctx, invalidPasswordCompromiseCascade())
	}
	selector, ok := owner.(PasswordCompromiseCascadeContributor)
	if !ok {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	policy := selector.PasswordCompromiseCascadePolicy()
	credential := w.state.credentialReceipt
	if policy.policy == nil || credential == nil || w.state.passwordCompromiseCascade != nil || w.state.feature == nil || w.state.lifecycle == nil || !passwordCompromiseCascadeSelected(w.state.feature.Operation) || !passwordCompromiseCascadePolicyMatches(command, policy) {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	b, life, event := w.state.binding, w.state.lifecycle.plan, w.state.lifecycle.record
	if event == nil || event.ID != lifecycleEventID(b.CommandID, life.EventIndex) || event.CommandID != b.CommandID || event.EventType != "password.compromised.v1" || event.SubjectType != "credential" ||
		event.SubjectID != b.RecordID || event.CascadeID != "" || event.CascadeGeneration != 0 || receipt.BeforeVersion != life.BeforeVersion || receipt.AfterVersion != life.AfterVersion ||
		credential.Credential.Version != receipt.AfterVersion || string(credential.Credential.ID) != b.RecordID {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	rows, err := w.Query(ctx, `SELECT status,version::text,legal_hold,legal_hold_version::text,credential_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID))
	if err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	var status, aggregate, holdVersion, authority string
	var hold bool
	valid := rows.Next() && rows.Scan(&status, &aggregate, &hold, &holdVersion, &authority) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	userVersion, userErr := canonicalFactorResetVersion(aggregate)
	legalVersion, legalErr := canonicalFactorResetVersion(holdVersion)
	authorityVersion, authorityErr := canonicalFactorResetVersion(authority)
	if !valid || userErr != nil || legalErr != nil || authorityErr != nil {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.UnavailableError{})
	}
	// The compromise mutation already refused terminal users; a suspended or
	// banned user's compromise still cascades.
	if status == "" || userVersion != credential.AfterUserVersion || authorityVersion != credential.AfterAuthorityVersion {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.ConflictError{})
	}
	p := policy.policy
	version := strconv.FormatUint(p.config.PolicyVersion, 10)
	if _, err := w.Exec(ctx, `INSERT INTO identity.status_policies(tenant_id,policy_version,definition) VALUES($1,$2::numeric,$3) ON CONFLICT DO NOTHING`, string(b.TenantID), version, p.definition); err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	rows, err = w.Query(ctx, `SELECT definition FROM identity.status_policies WHERE tenant_id=$1 AND policy_version=$2::numeric FOR SHARE`, string(b.TenantID), version)
	if err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	var retained []byte
	valid = rows.Next() && rows.Scan(&retained) == nil && !rows.Next() && rows.Err() == nil && bytes.Equal(retained, p.definition)
	rows.Close()
	clear(retained)
	if !valid {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.ConflictError{})
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	deadline := now.Add(p.config.MaximumDuration)
	if !postgresExactTime(deadline) || !deadline.After(now) {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.UnavailableError{})
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(key) != 16 {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	count, err := w.Exec(ctx, passwordCompromiseCascadeInsertSQL, string(id), string(b.TenantID), string(b.UserID), string(b.CommandID), key, b.OperationID, version, strconv.FormatUint(authorityVersion, 10), strconv.FormatUint(userVersion, 10), event.ID, now, deadline, hold, strconv.FormatUint(legalVersion, 10))
	if err != nil {
		return identity.LifecycleCascadeAdmission{}, err
	}
	if count != 1 {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.ConflictError{})
	}
	cascade := identity.LifecycleCascadeAdmission{CascadeID: id, Generation: 1, Kind: identity.PasswordCompromiseCascade, TenantID: b.TenantID, UserID: b.UserID, AuthorityVersion: authorityVersion, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	for i, consumer := range identity.PasswordCompromiseConsumers() {
		contract := p.config.ConsumerContracts[consumer]
		count, err := w.Exec(ctx, `INSERT INTO identity.status_consumers(tenant_id,cascade_id,ordinal,consumer_id,contract_version,contract_fingerprint,state) VALUES($1,$2,$3,$4,$5,$6,'pending')`, string(b.TenantID), string(id), int16(i), consumer, uint64(contract.Version), contract.Fingerprint[:])
		if err != nil {
			return identity.LifecycleCascadeAdmission{}, err
		}
		if count != 1 {
			return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.ConflictError{})
		}
		cascade.Owners = append(cascade.Owners, identity.RevocationOwnerReceipt{Owner: consumer, Status: identity.RevocationPending})
	}
	if cascade.Validate(b) != nil {
		return identity.LifecycleCascadeAdmission{}, w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	// Consumers whose effects this Work already applied acknowledge in the
	// same commit, at admission time, through the same ledger async
	// consumers use. Every other consumer stays pending.
	for _, consumer := range identity.PasswordCompromiseConsumers() {
		outcome, staged := w.state.passwordCompromiseOutcomes[consumer]
		if !staged {
			continue
		}
		count, err := w.Exec(ctx, `INSERT INTO identity.status_consumer_acknowledgements(tenant_id,cascade_id,consumer_id,outcome,acknowledged_at) VALUES($1,$2,$3,$4,$5)`, string(b.TenantID), string(id), consumer, string(outcome), now)
		if err != nil {
			return identity.LifecycleCascadeAdmission{}, err
		}
		if count != 1 {
			return identity.LifecycleCascadeAdmission{}, w.fail(ctx, identity.ConflictError{})
		}
	}
	event.CascadeID, event.CascadeGeneration = id, 1
	admitted := cascade.Clone()
	w.state.passwordCompromiseCascade = &admitted
	return cascade, nil
}

// synchronousPasswordCompromiseConsumer reports whether a consumer may acknowledge inside the
// compromise Work. The others run after commit through
// LockStatusCascadeConsumer.
func synchronousPasswordCompromiseConsumer(consumer string) bool {
	switch consumer {
	case "identity/password", "identity/session", "capability/postgres", "identity/mfa":
		return true
	}
	return false
}

// StagePasswordCompromiseConsumerOutcome records that the compromise owner's
// Work has already applied, during this exact ApplyFeature, every effect of
// one synchronous consumer. The kernel acknowledges it with the cascade's own
// admission in the same commit; nothing is written before admission. Only
// the registered compromise owner may call it, once per consumer, for
// identity/password, identity/session, capability/postgres or identity/mfa,
// and only applied or not_applicable: a local effect is never limited. Any
// other use poisons the Work. The kernel cannot observe another module's
// effect, so the compromise owner vouches for every consumer it stages: it
// must stage only after that consumer's effect returned successfully in
// this same ApplyFeature.
func (w Work) StagePasswordCompromiseConsumerOutcome(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, consumer string, outcome StatusConsumerOutcome) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	_, registration, _, err := w.FeatureScope(owner)
	if err != nil || !passwordCompromiseCascadeSelected(registration.Operation) || !synchronousPasswordCompromiseConsumer(consumer) || (outcome != StatusConsumerApplied && outcome != StatusConsumerNotApplicable) || w.state.passwordCompromiseCascade != nil {
		return w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	if _, staged := w.state.passwordCompromiseOutcomes[consumer]; staged {
		return w.fail(ctx, invalidPasswordCompromiseCascade())
	}
	if w.state.passwordCompromiseOutcomes == nil {
		w.state.passwordCompromiseOutcomes = map[string]StatusConsumerOutcome{}
	}
	w.state.passwordCompromiseOutcomes[consumer] = outcome
	return nil
}

const passwordCompromiseCascadeInsertSQL = `INSERT INTO identity.status_cascades(cascade_id,tenant_id,user_id,command_id,command_key,operation,generation,manifest_version,policy_version,authority_version,aggregate_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state,cascade_kind,authority_dimension,identifier_id)
VALUES($1,$2,$3,$4,$5,$6,1,'identity-lifecycle-consumers-v1',$7::numeric,$8::numeric,$9::numeric,$10,'password.compromised.v1',1,$11,$12,$13,$14::numeric,'pending','lifecycle.cascade.password_compromise','credential',NULL)`
