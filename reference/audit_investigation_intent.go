package reference

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const auditInvestigationSealedLimit = 1 << 20 // Audit/PostgreSQL intent-custody byte ceiling.

var errInvalidAuditInvestigationIntent = errors.New("identity/reference: invalid investigation intent")

// The binding is authenticated but not serialized with the secret query. The
// custody adapter keeps it alongside the opaque ciphertext and audit record.
type auditInvestigationBinding struct {
	TenantID        identity.TenantID
	Investigator    identity.UserID
	InvestigationID identity.InvestigationID
	AuditRecordID   identity.AuditID
	QueryDigest     [32]byte
}

// This descriptor retains query intent and the policy evaluation anchor, not
// a session credential, pagination cut, authorization decision or grant.
type auditInvestigationIntent struct {
	Operation     string
	Query         AuditSearchRequest
	PolicyVersion authorization.Revision
	AuthorizedAt  time.Time
	Reason        string
}

// appendQueryEvidence keeps existing access evidence independent of the query
// descriptor. The local recovery copy never contains the descriptor.
func (a auditReadAccess) appendQueryEvidence(ctx context.Context, query AuditSearchRequest, anchor time.Time, evidence string, count, size int) (identity.InvestigationID, [32]byte, error) {
	if !a.owner.config.RetainInvestigationIntents {
		return "", [32]byte{}, a.appendEvidence(ctx, audit.OutcomeSucceeded, evidence, count, size)
	}
	query.Cursor = ""
	intent := auditInvestigationIntent{Operation: a.action, Query: query, PolicyVersion: a.owner.config.PolicyVersion, AuthorizedAt: anchor, Reason: a.owner.config.Reason}
	digest, err := auditInvestigationQueryDigest(a.owner.config.DigestKey, intent)
	if err != nil {
		return "", [32]byte{}, identity.UnavailableError{}
	}
	// Reuse the original audit record's immutable identity rather than leave
	// an investigation handle available for reuse after query expiration.
	recordID := identity.AuditID(a.id)
	binding := auditInvestigationBinding{TenantID: a.original.TenantID, Investigator: a.original.UserID,
		InvestigationID: identity.InvestigationID(recordID), AuditRecordID: recordID, QueryDigest: digest}
	sealed, err := sealAuditInvestigationIntent(a.owner.config.DigestKey, binding, intent)
	if err != nil {
		return "", [32]byte{}, identity.UnavailableError{}
	}
	defer clear(sealed)
	commit := func(ctx context.Context, record audit.Record) (audit.AppendResult, error) {
		return a.owner.writer.CommitInvestigationIntent(ctx, record, auditpg.InvestigationIntent{
			TenantID: string(binding.TenantID), InvestigationID: string(binding.InvestigationID),
			ActorID: string(binding.Investigator), AuditRecordID: string(binding.AuditRecordID), QueryDigest: binding.QueryDigest, Sealed: sealed,
		})
	}
	if err := a.appendEvidenceWith(ctx, audit.OutcomeSucceeded, evidence, count, size, commit); err != nil {
		return "", [32]byte{}, err
	}
	return binding.InvestigationID, digest, nil
}

func normalizeAuditInvestigationIntent(intent auditInvestigationIntent) (auditInvestigationIntent, error) {
	query := intent.Query
	if query.Cursor != "" || intent.PolicyVersion == 0 || !validAuditReadLabel(intent.Reason) || intent.AuthorizedAt.IsZero() {
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	intent.AuthorizedAt = intent.AuthorizedAt.Round(0).UTC()
	switch intent.Operation {
	case auditSearchAction:
		normalized, _, empty, err := normalizeAuditSearch(query)
		if err != nil {
			return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
		}
		intent.Query = normalized
		if empty {
			// A sub-microsecond range may contain no recording instant.
			// Keep the valid original bounds so replay can prove that again.
			intent.Query.From, intent.Query.To = query.From.Round(0).UTC(), query.To.Round(0).UTC()
		}
	case auditListAction:
		predicates := query.Predicates
		fields := []AuditFieldName{AuditActorID, AuditSubjectID}
		if len(predicates.EventTypes)+len(predicates.ActorIDs)+len(predicates.SubjectIDs)+len(predicates.ResourceIDs) != 0 ||
			!slices.Equal(query.Projection.Fields, fields) {
			return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
		}
		native, empty, err := newAuditListQuery(AuditListRequest{TenantID: query.TenantID, From: query.From, To: query.To, Limit: query.Limit})
		if err != nil {
			return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
		}
		intent.Query.Predicates = AuditIndexedPredicates{}
		intent.Query.Projection.Fields = fields
		if empty {
			intent.Query.From, intent.Query.To = query.From.Round(0).UTC(), query.To.Round(0).UTC()
		} else {
			intent.Query.From, intent.Query.To = native.From(), native.Through()
		}
	default:
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	return intent, nil
}

func auditInvestigationQueryDigest(key [32]byte, intent auditInvestigationIntent) ([32]byte, error) {
	normalized, err := normalizeAuditInvestigationIntent(intent)
	if err != nil || key == ([32]byte{}) {
		return [32]byte{}, errInvalidAuditInvestigationIntent
	}
	return normalizedInvestigationQueryDigest(key, normalized)
}

func normalizedInvestigationQueryDigest(key [32]byte, normalized auditInvestigationIntent) ([32]byte, error) {
	if normalized.Operation == auditSearchAction {
		// Native Search already uses inward rounding in its published digest.
		query, _, _, err := normalizeAuditSearch(normalized.Query)
		if err != nil {
			return [32]byte{}, errInvalidAuditInvestigationIntent
		}
		return auditSearchQueryDigest(key, query)
	}
	query := normalized.Query
	encoded, err := json.Marshal(struct {
		TenantID identity.TenantID
		From, To time.Time
		Limit    uint32
	}{query.TenantID, query.From, query.To, query.Limit})
	if err != nil {
		return [32]byte{}, errInvalidAuditInvestigationIntent
	}
	defer clear(encoded)
	digest := hmac.New(sha256.New, key[:])
	_, _ = digest.Write([]byte("identity.audit.list/query/v1\x00"))
	_, _ = digest.Write(encoded)
	return [32]byte(digest.Sum(nil)), nil
}

func sealAuditInvestigationIntent(key [32]byte, binding auditInvestigationBinding, intent auditInvestigationIntent) ([]byte, error) {
	normalized, err := normalizeAuditInvestigationIntent(intent)
	if err != nil || validateInvestigationIntentDigest(key, binding, normalized) != nil {
		return nil, errInvalidAuditInvestigationIntent
	}
	aead, aad, err := auditInvestigationAEAD(key, binding)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(normalized)
	if err != nil {
		return nil, errInvalidAuditInvestigationIntent
	}
	defer clear(payload)
	if len(payload) > auditInvestigationSealedLimit-aead.Overhead() {
		return nil, errInvalidAuditInvestigationIntent
	}
	return aead.Seal(nil, nil, payload, aad), nil // #nosec G407 -- NewGCMWithRandomNonce draws a fresh nonce on Seal and requires a nil one.
}

func openAuditInvestigationIntent(key [32]byte, binding auditInvestigationBinding, sealed []byte) (auditInvestigationIntent, error) {
	if len(sealed) == 0 || len(sealed) > auditInvestigationSealedLimit {
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	aead, aad, err := auditInvestigationAEAD(key, binding)
	if err != nil {
		return auditInvestigationIntent{}, err
	}
	payload, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	defer clear(payload)
	var intent auditInvestigationIntent
	if err := json.Unmarshal(payload, &intent); err != nil {
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	normalized, err := normalizeAuditInvestigationIntent(intent)
	if err != nil || validateInvestigationIntentDigest(key, binding, normalized) != nil {
		return auditInvestigationIntent{}, errInvalidAuditInvestigationIntent
	}
	return normalized, nil
}

func validateInvestigationIntentDigest(key [32]byte, binding auditInvestigationBinding, normalized auditInvestigationIntent) error {
	if normalized.Query.TenantID != binding.TenantID {
		return errInvalidAuditInvestigationIntent
	}
	digest, err := normalizedInvestigationQueryDigest(key, normalized)
	if err != nil || !hmac.Equal(digest[:], binding.QueryDigest[:]) {
		return errInvalidAuditInvestigationIntent
	}
	return nil
}

func auditInvestigationAEAD(key [32]byte, binding auditInvestigationBinding) (cipher.AEAD, []byte, error) {
	if key == ([32]byte{}) || !identity.AuditID(binding.TenantID).Valid() || !identity.AuditID(binding.Investigator).Valid() ||
		!binding.InvestigationID.Valid() || !binding.AuditRecordID.Valid() || binding.QueryDigest == ([32]byte{}) {
		return nil, nil, errInvalidAuditInvestigationIntent
	}
	encoded, err := json.Marshal(binding)
	if err != nil {
		return nil, nil, errInvalidAuditInvestigationIntent
	}
	// Derive a separate key per exact investigation audit record and keep
	// the same versioned binding authenticated as associated data.
	aad := append([]byte("identity.audit.investigation/seal/v1\x00"), encoded...)
	prf := hmac.New(sha256.New, key[:])
	_, _ = prf.Write(aad)
	material := prf.Sum(nil)
	defer clear(material)
	block, err := aes.NewCipher(material)
	if err != nil {
		return nil, nil, errInvalidAuditInvestigationIntent
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, errInvalidAuditInvestigationIntent
	}
	return aead, aad, nil
}
