package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Original preparation only: no fresh observation, capability, cookie or CSRF.
// The request-key intent digest already binds the approved recipient/channel.
type adminMFARecoveryIssueInput struct {
	at            time.Time
	target        kernel.UserAuthorityAdmission
	sessionID     string
	networkDigest [32]byte
}

func (adminMFARecoveryIssueInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.adminMFARecoveryIssueInput(redacted)"))
}

type adminMFARecoveryIssueInputCodec struct {
	crypto    *envelope.Service
	activeKey string
	profile   [32]byte
}

// The existing request-key ciphertext is the sole durable input owner. This
// bounded versioned DTO never persists a raw network or reusable credential.
const adminMFARecoveryIssueInputMaximumBytes = 4096

type adminMFARecoveryIssueStoredInput struct {
	Schema                     uint32
	At                         time.Time
	UserAuthorityVersion       uint64
	IdentifierAuthorityVersion uint64
	CredentialAuthorityVersion uint64
	SessionID                  string
	NetworkDigest              [32]byte
}

func validAdminMFARecoveryIssueInputText(s string) bool {
	if len(s) == 0 || len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (in adminMFARecoveryIssueInput) valid() bool {
	return in.at.After(time.Unix(0, 0)) && in.at.UTC().Year() <= 9999 && in.at.Location() == time.UTC && in.at.Nanosecond()%1000 == 0 &&
		in.target.UserAuthorityVersion > 0 && in.target.IdentifierAuthorityVersion > 0 && in.target.CredentialAuthorityVersion > 0 &&
		validAdminMFARecoveryIssueInputText(in.sessionID) && in.networkDigest != ([32]byte{})
}

func (c adminMFARecoveryIssueInputCodec) aad(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-recovery-issue", SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	descriptor := kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if c.crypto == nil || c.profile == ([32]byte{}) || !validAdminMFARecoveryIssueInputText(k.Namespace) ||
		!validAdminMFARecoveryIssueInputText(string(k.Scope.TenantID)) || !validAdminMFARecoveryIssueInputText(string(k.Scope.ActorID)) ||
		k.Scope.ActorKind != authorization.SubjectUser || k.Scope.Method != "POST" || k.Scope.RouteID != op.OperationID ||
		k.Feature != (kernel.FeatureRegistration{Contributor: descriptor, Operation: op}) || k.PolicyVersion == 0 || k.IntentDigest == ([32]byte{}) ||
		!validAdminMFARecoveryIssueInputText(string(k.Admission.CommandID)) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	// RequestKeyPreparationBinding deliberately rejects generic serialization;
	// enumerate its complete scalar binding as in the native MFA input codec.
	frame, err := json.Marshal(struct {
		Namespace             string
		Scope                 kernel.RequestKeyScope
		Admission             kernel.RequestKeyAdmission
		Feature               kernel.FeatureRegistration
		Policy                uint64
		Intent, Configuration [32]byte
	}{k.Namespace, k.Scope, k.Admission, k.Feature, k.PolicyVersion, k.IntentDigest, c.profile})
	if err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "mfa-admin-recovery-issue-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (c adminMFARecoveryIssueInputCodec) seal(ctx context.Context, k kernel.RequestKeyPreparationBinding, in adminMFARecoveryIssueInput) ([]byte, error) {
	if ctx == nil || !in.valid() || len(c.activeKey) == 0 {
		return nil, identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	aad, err := c.aad(k)
	if err != nil {
		return nil, err
	}
	stored := adminMFARecoveryIssueStoredInput{1, in.at, in.target.UserAuthorityVersion, in.target.IdentifierAuthorityVersion, in.target.CredentialAuthorityVersion, in.sessionID, in.networkDigest}
	plain, err := json.Marshal(stored)
	defer clear(plain)
	if err != nil || len(plain) > adminMFARecoveryIssueInputMaximumBytes {
		return nil, identity.ForbiddenError{}
	}
	sealed, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, Context: aad, KeyReference: c.activeKey})
	if cause := ctx.Err(); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) == 0 || len(wire) > adminMFARecoveryIssueInputMaximumBytes {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (c adminMFARecoveryIssueInputCodec) open(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (adminMFARecoveryIssueInput, error) {
	var zero adminMFARecoveryIssueInput
	if ctx == nil || len(wire) == 0 || len(wire) > adminMFARecoveryIssueInputMaximumBytes {
		return zero, identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	aad, err := c.aad(k)
	if err != nil {
		return zero, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	plain, err := c.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if cause := ctx.Err(); cause != nil {
		return zero, cause
	}
	if err != nil || len(plain) == 0 || len(plain) > adminMFARecoveryIssueInputMaximumBytes {
		return zero, identity.UnavailableError{}
	}
	var stored adminMFARecoveryIssueStoredInput
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&stored) != nil || decoder.Decode(new(any)) != io.EOF {
		return zero, identity.ForbiddenError{}
	}
	// Canonical equality rejects duplicate fields, alternate encodings and
	// omitted fields rather than accepting ambiguous retained native input.
	canonical, err := json.Marshal(stored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, plain) || stored.Schema != 1 {
		return zero, identity.ForbiddenError{}
	}
	in := adminMFARecoveryIssueInput{at: stored.At, target: kernel.UserAuthorityAdmission{UserAuthorityVersion: stored.UserAuthorityVersion, IdentifierAuthorityVersion: stored.IdentifierAuthorityVersion, CredentialAuthorityVersion: stored.CredentialAuthorityVersion}, sessionID: stored.SessionID, networkDigest: stored.NetworkDigest}
	if !in.valid() {
		return zero, identity.ForbiddenError{}
	}
	return in, nil
}
