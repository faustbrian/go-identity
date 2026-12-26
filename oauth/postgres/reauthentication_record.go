package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

const maximumOAuthReauthenticationRecordBytes = 32768

// ReauthenticationSigningKey retains immutable evidence-signing custody, never
// a provider token or a user credential. Its only signing method is private to
// the native producer. The deployment owns rotation and its original buffer.
type ReauthenticationSigningKey struct {
	apply  func(auth.SignedReauthenticationRecord) (auth.SignedReauthenticationRecord, error)
	public func() (string, ed25519.PublicKey)
}

func NewReauthenticationSigningKey(id string, private ed25519.PrivateKey) (ReauthenticationSigningKey, error) {
	invalid := identity.InvalidInputError{Field: "oauth_reauthentication_signing_key"}
	if !rpASCII(id, 1, 128) || len(private) != ed25519.PrivateKeySize {
		return ReauthenticationSigningKey{}, invalid
	}
	owned := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	if !bytes.Equal(owned, private) {
		clear(owned)
		return ReauthenticationSigningKey{}, invalid
	}
	id = strings.Clone(id)
	return ReauthenticationSigningKey{public: func() (string, ed25519.PublicKey) { return id, bytes.Clone(owned[ed25519.SeedSize:]) }, apply: func(r auth.SignedReauthenticationRecord) (auth.SignedReauthenticationRecord, error) {
		r.KeyID, r.Signature = id, nil
		if !oauthReauthenticationRecordScope(r) {
			return auth.SignedReauthenticationRecord{}, identity.ForbiddenError{}
		}
		frame, err := r.SigningBytes()
		if err != nil {
			return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
		}
		r.Signature = ed25519.Sign(owned, frame)
		return r, nil
	}}, nil
}

func (k ReauthenticationSigningKey) sign(r auth.SignedReauthenticationRecord) (auth.SignedReauthenticationRecord, error) {
	if k.apply == nil {
		return auth.SignedReauthenticationRecord{}, identity.InvalidInputError{Field: "oauth_reauthentication_signing_key"}
	}
	return k.apply(r)
}

func (ReauthenticationSigningKey) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ReauthenticationSigningKey(redacted)"))
}
func (ReauthenticationSigningKey) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (k ReauthenticationSigningKey) MarshalText() ([]byte, error) { return k.MarshalJSON() }

func oauthReauthenticationRecordScope(r auth.SignedReauthenticationRecord) bool {
	p := r.Proof
	_, err := identity.ParseCommandID(string(p.Proof.ID))
	return err == nil && r.ProofVersion == 1 && p.Proof.Method == "oauth" && p.Proof.Assurance == auth.AssuranceSingleFactor && p.Proof.Purpose == "identity.password.set" && p.Action == "identity.password.set"
}

func encodeOAuthReauthenticationRecord(r auth.SignedReauthenticationRecord) ([]byte, error) {
	if !oauthReauthenticationRecordScope(r) || len(r.Signature) != ed25519.SignatureSize {
		return nil, auth.ErrInvalidProof
	}
	if _, err := r.SigningBytes(); err != nil {
		return nil, auth.ErrInvalidProof
	}
	wire, err := json.Marshal(r)
	if err != nil || len(wire) > maximumOAuthReauthenticationRecordBytes {
		return nil, auth.ErrInvalidProof
	}
	return wire, nil
}

func decodeOAuthReauthenticationRecord(id auth.ProofID, tenant, user string, wire []byte) (auth.SignedReauthenticationRecord, error) {
	var r auth.SignedReauthenticationRecord
	if len(wire) == 0 || len(wire) > maximumOAuthReauthenticationRecordBytes || decodeRPOutput(wire, &r) != nil || r.Proof.Proof.ID != id || r.Proof.Proof.Tenant != tenant || r.Proof.Proof.Subject != user {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	canonical, err := encodeOAuthReauthenticationRecord(r)
	if err != nil || !bytes.Equal(canonical, wire) {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	return r, nil
}

// Reauthentication returns only the original signed output of a committed
// native command. It does not authenticate, consume or renew that evidence.
// Upstream authentication validates provenance; the later protected operation
// retains current-owner and one-use responsibility. Pending/absent output is
// uniformly unavailable as a proof, without reconstructing provider custody.
func (s *ReauthenticationService) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	if s == nil || ctx == nil || s.pool == nil {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := s.pool.Raw().Query(ctx, `SELECT p.tenant_id,p.user_id,CASE WHEN octet_length(p.record)<=$2 THEN p.record ELSE ''::bytea END
 FROM `+rpQuotedSchema(s.config.Schema)+`.reauthentication_records p JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE p.proof_id=$1 AND c.state='committed' LIMIT 2`, string(id), maximumOAuthReauthenticationRecordBytes)
	if err != nil {
		return auth.SignedReauthenticationRecord{}, reauthenticationReadError(ctx)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || identity.CallerCause(ctx) != nil {
			return auth.SignedReauthenticationRecord{}, reauthenticationReadError(ctx)
		}
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	var tenant, user string
	var wire []byte
	if rows.Scan(&tenant, &user, &wire) != nil || rows.Next() || rows.Err() != nil {
		return auth.SignedReauthenticationRecord{}, reauthenticationReadError(ctx)
	}
	defer clear(wire)
	if err := identity.CallerCause(ctx); err != nil {
		return auth.SignedReauthenticationRecord{}, err
	}
	return decodeOAuthReauthenticationRecord(id, tenant, user, wire)
}

func reauthenticationReadError(ctx context.Context) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
