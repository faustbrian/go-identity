package identity

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleEventID is a distinct random 128-bit event identity. Admission must
// retain it with its original command; delivery attempts never allocate it.
type LifecycleEventID string

// ErrInvalidLifecycleEnvelope redacts malformed or unsupported event metadata.
var ErrInvalidLifecycleEnvelope = errors.New("identity: invalid lifecycle envelope")

// NewLifecycleEventID allocates one nonzero random identity, independently of
// command and transport-effect IDs. Failure returns no usable ID.
func NewLifecycleEventID() (LifecycleEventID, error) {
	id, err := newID(rand.Reader, ErrSubjectIDEntropy)
	if err != nil {
		return "", ErrInvalidLifecycleEnvelope
	}
	return LifecycleEventID(id), nil
}

// ParseLifecycleEventID accepts only the original canonical 22-character form.
// Parsing proves structure, not randomness, admission or persistence authority.
func ParseLifecycleEventID(raw string) (LifecycleEventID, error) {
	if _, ok := decodeID(raw); !ok {
		return "", ErrInvalidLifecycleEnvelope
	}
	return LifecycleEventID(raw), nil
}

// LifecycleEventSchemaV1 is a closed implemented event schema, not a free-form topic.
type LifecycleEventSchemaV1 string

// LifecycleIdentityCreatedV1 is the initial identity creation event contract.
const LifecycleIdentityCreatedV1 LifecycleEventSchemaV1 = "identity.created.v1"

// LifecycleAggregateKindV1 identifies a catalog-owned aggregate, not a table.
type LifecycleAggregateKindV1 string

// LifecycleAggregateIdentityV1 identifies the identity owner.
const LifecycleAggregateIdentityV1 LifecycleAggregateKindV1 = "identity"

// LifecycleActorV1 retains the original admitted actor. Its ID is pseudonymous;
// the kind is the existing authorization contract, never a new actor authority.
type LifecycleActorV1 struct {
	Kind authorization.SubjectKind
	ID   SubjectID
}

// LifecycleIdentityCreatedPayloadV1 is the closed creation union arm. It cannot
// carry user attributes, direct identifiers, credentials or arbitrary reasons.
type LifecycleIdentityCreatedPayloadV1 struct{ Status Status }

// LifecycleEnvelopeSpecV1 is construction input for the closed supported arms.
// All IDs are canonical nonzero 128-bit values. The native owner supplies actor,
// policy, version and PostgreSQL UTC occurrence time; structural construction
// cannot attest their provenance, authorization or commit. This arm has no
// impersonation, causation or destructive cascade, so those references are absent.
// Minor versions are additive; major 1 is the only supported interpretation.
type LifecycleEnvelopeSpecV1 struct {
	EventID                  LifecycleEventID
	Schema                   LifecycleEventSchemaV1
	SchemaMajor, SchemaMinor uint16
	AggregateKind            LifecycleAggregateKindV1
	AggregateID              SubjectID
	AggregateVersion         uint64
	TenantID                 TenantID
	CommandID                CommandID
	OccurredAtMicroseconds   int64
	PolicyVersion            uint64
	Actor                    LifecycleActorV1
	CorrelationID            CommandID
	Payload                  LifecycleIdentityCreatedPayloadV1
	// SiteDisabled is the distinct site-disable union arm. Exactly the arm
	// selected by Schema is populated; the legacy creation payload is unchanged.
	SiteDisabled LifecycleCaptchaSiteDisabledPayloadV1
	// EpochPublished is the distinct native publication union arm. Its original
	// before revision may be zero; no other active payload is permitted with it.
	EpochPublished LifecycleRiskEpochPublishedPayloadV1
	// ConfigurationChanged is the distinct managed-verifier revision arm.
	ConfigurationChanged LifecycleCaptchaConfigurationChangedPayloadV1
	// SecretRotated selects actual provider-credential custody, not replay keys.
	SecretRotated LifecycleCaptchaSecretRotatedPayloadV1
	// CacheReset is the distinct native HIBP arm, without provider data.
	CacheReset LifecycleHIBPCacheResetPayloadV1
	// HIBPConfigurationChanged is the distinct actual provider configuration arm.
	HIBPConfigurationChanged LifecycleHIBPConfigurationChangedPayloadV1
	// EpochUnavailable is the distinct withdrawal of native primary eligibility.
	EpochUnavailable LifecycleRiskEpochUnavailablePayloadV1
	// SessionRevoked retains the actual predecessor session revision. The
	// successor is AggregateVersion; this is not the stored session payload.
	SessionRevoked LifecycleSessionRevokedPayloadV1
	// SessionFamilyRevoked is the separate native family transition. It must
	// never be supplied with a single-session or other catalog payload.
	SessionFamilyRevoked LifecycleSessionFamilyRevokedPayloadV1
	// RiskPolicyChanged is the selected native current-policy transition, never
	// mixed with provider configuration, epoch publication or session effects.
	RiskPolicyChanged LifecycleRiskPolicyChangedPayloadV1
	// ReplayCompleted is the separate replay-completion arm on the replay
	// aggregate, never mixed with epoch publication or any other payload.
	ReplayCompleted LifecycleRiskReplayCompletedPayloadV1
}

// LifecycleEnvelopeV1 owns immutable canonical CBOR and scalar metadata. Zero is
// invalid; concurrent reads are safe. It owns no emitter, transaction, journal,
// checkpoint or consumer authority. Unknown major/union variants are rejected
// for reconciliation; accepting a value never authorizes applying an event.
type LifecycleEnvelopeV1 struct{ state *lifecycleEnvelopeState }
type lifecycleEnvelopeState struct {
	record LifecycleEnvelopeSpecV1
	wire   []byte
}

// NewLifecycleEnvelopeV1 validates and copies the selected implemented catalog arm.
// It performs no IO, clock reads, authority checks or implicit ID allocation.
func NewLifecycleEnvelopeV1(spec LifecycleEnvelopeSpecV1) (LifecycleEnvelopeV1, error) {
	if !validLifecycleEnvelope(spec) {
		return LifecycleEnvelopeV1{}, ErrInvalidLifecycleEnvelope
	}
	return LifecycleEnvelopeV1{state: &lifecycleEnvelopeState{record: spec, wire: lifecycleEnvelopeCBOR(spec)}}, nil
}

func validLifecycleEnvelope(s LifecycleEnvelopeSpecV1) bool {
	for _, value := range []string{string(s.EventID), string(s.AggregateID), string(s.TenantID), string(s.CommandID), string(s.Actor.ID), string(s.CorrelationID)} {
		if _, ok := decodeID(value); !ok {
			return false
		}
	}
	creation := s.Schema == LifecycleIdentityCreatedV1 && s.AggregateKind == LifecycleAggregateIdentityV1 && s.AggregateVersion == 1 &&
		s.Payload.Status == StatusActive && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) && s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{})
	site := validCaptchaSiteDisabledEnvelope(s) && s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{})
	priorArm := (creation || site || validRiskEpochPublishedEnvelope(s)) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{})
	configuration := validCaptchaConfigurationChangedEnvelope(s) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) && s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{})
	existingArm := (priorArm || configuration) && s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{})
	secret := validCaptchaSecretRotatedEnvelope(s) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) && s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{})
	cache := validHIBPCacheResetEnvelope(s) && s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{})
	prior := (existingArm || secret || cache) && s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{})
	known := (prior || validHIBPConfigurationChangedEnvelope(s)) && s.EpochUnavailable == (LifecycleRiskEpochUnavailablePayloadV1{})
	existing := (known || validRiskEpochUnavailableEnvelope(s)) && s.SessionRevoked == (LifecycleSessionRevokedPayloadV1{})
	priorSession := (existing || validSessionRevokedEnvelope(s)) && s.SessionFamilyRevoked == (LifecycleSessionFamilyRevokedPayloadV1{})
	priorPolicy := (priorSession || validSessionFamilyRevokedEnvelope(s)) && s.RiskPolicyChanged == (LifecycleRiskPolicyChangedPayloadV1{})
	priorReplay := (priorPolicy || validRiskPolicyChangedEnvelope(s)) && s.ReplayCompleted == (LifecycleRiskReplayCompletedPayloadV1{})
	return string(s.EventID) != string(s.CommandID) && (priorReplay || validRiskReplayCompletedEnvelope(s)) && s.SchemaMajor == 1 && s.PolicyVersion > 0 &&
		s.OccurredAtMicroseconds >= -62135596800000000 && s.OccurredAtMicroseconds <= 253402300799999999 &&
		(s.Actor.Kind == authorization.SubjectUser || s.Actor.Kind == authorization.SubjectAPIKey || s.Actor.Kind == authorization.SubjectServiceAccount)
}

// Valid reports structural construction/parsing, not authoritative publication.
func (e LifecycleEnvelopeV1) Valid() bool { return e.state != nil }

// Record returns a caller-owned scalar projection; zero returns an invalid record.
func (e LifecycleEnvelopeV1) Record() LifecycleEnvelopeSpecV1 {
	if e.state == nil {
		return LifecycleEnvelopeSpecV1{}
	}
	return e.state.record
}

// MarshalBinary returns owned deterministic CBOR, preserving accepted minor fields.
func (e LifecycleEnvelopeV1) MarshalBinary() ([]byte, error) {
	if e.state == nil {
		return nil, ErrInvalidLifecycleEnvelope
	}
	return append([]byte(nil), e.state.wire...), nil
}

// Format prevents ordinary logging from exposing pseudonymous scope data.
func (LifecycleEnvelopeV1) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("identity.LifecycleEnvelopeV1(redacted)"))
}

// MarshalJSON refuses accidental conversion into another event wire profile.
func (LifecycleEnvelopeV1) MarshalJSON() ([]byte, error) { return nil, ErrInvalidLifecycleEnvelope }
