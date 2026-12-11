package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// MagicLinkDeliveryOrigin joins retained Capability provenance to the exact
// original queued effect. It carries no bearer proof or cleanup authority.
type MagicLinkDeliveryOrigin struct {
	TenantID           identity.TenantID
	UserID             identity.UserID
	CommandID          identity.CommandID
	CommandFingerprint [32]byte
	CommandGeneration  uint64
	Grant              CapabilityPlan
	EffectID           string
}

func (MagicLinkDeliveryOrigin) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.MagicLinkDeliveryOrigin(redacted)"))
}

func (MagicLinkDeliveryOrigin) MarshalJSON() ([]byte, error) { return nil, invalidPlan() }

// ReadMagicLinkDeliveryRecipientClass matches an exact committed native
// request and queued effect in the cleanup caller's already admitted primary
// transaction. Unspecified with no error means ambiguous historical signup
// intent, not an existing account. It reads no preparation or bearer material,
// grants no authority, and does not open a transaction or acknowledge erasure.
func ReadMagicLinkDeliveryRecipientClass(ctx context.Context, tx pgx.Tx, origin MagicLinkDeliveryOrigin) (MagicLinkRecipientClass, error) {
	if ctx == nil || nilQueryDependency(tx) || !validMagicLinkDeliveryOrigin(origin) {
		return MagicLinkRecipientClassUnspecified, identity.InvalidInputError{Field: "magic_link_delivery_origin"}
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(origin.CommandID))
	op := "identity.magic-link.request"
	var safe, fingerprint, wire []byte
	defer func() { clear(safe); clear(fingerprint); clear(wire) }()
	var generationText string
	if err := tx.QueryRow(ctx, magicLinkDeliveryOriginSQL, id, string(origin.TenantID), op).Scan(&safe, &fingerprint, &wire, &generationText); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MagicLinkRecipientClassUnspecified, identity.UnavailableError{}
		}
		return MagicLinkRecipientClassUnspecified, readFailure(ctx, err)
	}
	gen, err := strconv.ParseUint(generationText, 10, 64)
	if err != nil {
		return MagicLinkRecipientClassUnspecified, identity.UnavailableError{}
	}
	return decodeMagicLinkDeliveryRecipientClass(origin, safe, fingerprint, wire, gen)
}

const magicLinkDeliveryOriginSQL = `SELECT c.safe_fields,c.fingerprint,j.command_plan,j.generation::text
 FROM identity.identity_command_id_claims c JOIN identity.commands j
 ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose
 WHERE c.command_id=$1 AND c.tenant_id=$2 AND c.purpose=$3 AND NOT c.retired
 AND j.state='committed' AND j.terminal_class='committed' AND j.command_plan IS NOT NULL`

func validMagicLinkDeliveryOrigin(o MagicLinkDeliveryOrigin) bool {
	owner := identity.User{TenantID: o.TenantID, ID: o.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCommandID(string(o.CommandID))
	return err == nil && owner.Validate(o.TenantID) == nil && deliveryIdentifier(o.EffectID) &&
		o.CommandFingerprint != ([32]byte{}) && o.CommandGeneration != 0 && o.Grant.Purpose == "identity.magic-link.consume"
}

func decodeMagicLinkDeliveryRecipientClass(origin MagicLinkDeliveryOrigin, safeFields, fingerprint, wire []byte, generation uint64) (MagicLinkRecipientClass, error) {
	fail := func() (MagicLinkRecipientClass, error) {
		return MagicLinkRecipientClassUnspecified, identity.UnavailableError{}
	}
	if !validMagicLinkDeliveryOrigin(origin) || len(fingerprint) != 32 || [32]byte(fingerprint) != origin.CommandFingerprint || generation != origin.CommandGeneration {
		return fail()
	}
	b, operation, err := decodeObservedScope(safeFields)
	if err != nil || operation == nil || !magicLinkRequestOperation(*operation) || b.TenantID != origin.TenantID || b.CommandID != origin.CommandID {
		return fail()
	}
	p, err := decodeFeaturePlan(b, origin.CommandFingerprint, wire)
	if err != nil || p.Feature == nil || p.Feature.Operation != *operation || p.CapabilityIssuance == nil ||
		p.CapabilityIssuance.MagicLinkRecipientUserID != origin.UserID || len(p.CapabilityIssuance.Grants) != 1 ||
		p.Delivery == nil || len(p.Delivery.Intents) != 1 {
		return fail()
	}
	grant, expected := p.CapabilityIssuance.Grants[0], origin.Grant
	if !grant.ExpiresAt.Equal(expected.ExpiresAt) {
		return fail()
	}
	expected.ExpiresAt = grant.ExpiresAt
	effect := p.Delivery.Intents[0]
	if grant != expected || effect.EffectID != origin.EffectID || effect.EffectIndex != 0 ||
		effect.Purpose != b.OperationID || effect.SubjectID != b.AnonymousFlowID || !effect.ExpiresAt.Equal(grant.ExpiresAt) {
		return fail()
	}
	class := p.CapabilityIssuance.MagicLinkRecipientClass
	if class == MagicLinkRecipientClassUnspecified && !p.MagicLinkRequestAcceptance {
		return MagicLinkRecipientClassExisting, nil
	}
	return class, nil
}
