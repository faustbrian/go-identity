package ssohttp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-sso"
)

const providerCredentialsRotateOperation = "identity.sso.provider.credentials-rotate"

// ProviderCredentialsRotateIngress authenticates bounded encrypted envelope
// bytes against the exact supplied immutable binding using the selected native
// ingress key. It must return a portable reference with that same binding,
// retain no borrowed bytes, honor ctx and support concurrent calls. This does
// not grant credentials authority: the native transition reauthenticates the
// reference and checks fresh org:sso-credentials and current provider state.
type ProviderCredentialsRotateIngress interface {
	ParseProviderCredentialReference(context.Context, []byte, sso.CredentialReferenceContext) (sso.EncryptedCredentialReference, error)
}

// ProviderCredentialsRotateRequest preserves one original browser intent and
// key for the selected disabled static provider. Command identity, current
// authority, credential generation and recovery remain native-owned. The
// reference and explicit no-overlap policy grant neither enablement nor active-use authority.
// Callers must preserve every field across retries.
type ProviderCredentialsRotateRequest struct {
	ProviderID          string
	ExpectedVersion     uint64
	CredentialReference sso.EncryptedCredentialReference
	OverlapPolicy       sso.CredentialOverlapPolicy
	Key                 identity.IdempotencyKey
}

func (ProviderCredentialsRotateRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderCredentialsRotateRequest(redacted)"))
}
func (ProviderCredentialsRotateRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderCredentialsRotateRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// The transport owns its closed wire and preserves supplied intent; it must
// call this handoff only after current session, original CSRF/origin and shared
// administrative admission. Tenant comes from the trusted route, while the
// organization/key are immutable selected composition, never JSON selectors.
// The outer RequestDecoder bounds the body and rejects duplicate object keys.
func providerCredentialsRotateDecode(ctx context.Context, body map[string]json.RawMessage, key identity.IdempotencyKey, tenant identity.TenantID, organization, envelopeKey string, ingress ProviderCredentialsRotateIngress) (ProviderCredentialsRotateRequest, error) {
	return providerCredentialsRotateDecodeForProtocol(ctx, body, key, tenant, organization, envelopeKey, "oidc", ingress)
}

func providerCredentialsRotateDecodeForProtocol(ctx context.Context, body map[string]json.RawMessage, key identity.IdempotencyKey, tenant identity.TenantID, organization, envelopeKey, protocol string, ingress ProviderCredentialsRotateIngress) (ProviderCredentialsRotateRequest, error) {
	return providerCredentialsRotateDecodeSelected(ctx, body, key, tenant, organization, envelopeKey, protocol, false, ingress)
}

// providerCredentialsRotateDecodeSelected also accepts overlap mode
// "enabled-immediate" when the route selected enabled OIDC cutover.
func providerCredentialsRotateDecodeSelected(ctx context.Context, body map[string]json.RawMessage, key identity.IdempotencyKey, tenant identity.TenantID, organization, envelopeKey, protocol string, enabledCutover bool, ingress ProviderCredentialsRotateIngress) (ProviderCredentialsRotateRequest, error) {
	invalid := func() (ProviderCredentialsRotateRequest, error) {
		return ProviderCredentialsRotateRequest{}, identityhttp.ErrInvalidInput
	}
	if ctx == nil || !configuredOwner(ingress) || key == (identity.IdempotencyKey{}) || !providerCredentialsRotationProtocol(protocol) {
		return invalid()
	}
	if err := ctx.Err(); err != nil {
		return ProviderCredentialsRotateRequest{}, err
	}
	var request ProviderCredentialsRotateRequest
	if len(body) != 4 || json.Unmarshal(body["providerID"], &request.ProviderID) != nil || !directoryProviderID(sso.ProviderID(request.ProviderID)) || json.Unmarshal(body["expectedVersion"], &request.ExpectedVersion) != nil || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 {
		return invalid()
	}
	var reference, overlap map[string]json.RawMessage
	if json.Unmarshal(body["credentialReference"], &reference) != nil || len(reference) != 4 || json.Unmarshal(body["overlapPolicy"], &overlap) != nil || len(overlap) != 1 {
		return invalid()
	}
	var mode, encoded, generation, issued, expires string
	if json.Unmarshal(overlap["mode"], &mode) != nil || mode != "none" && (mode != "enabled-immediate" || !enabledCutover || protocol != "oidc") || json.Unmarshal(reference["envelope"], &encoded) != nil || len(encoded) == 0 || len(encoded) > base64.RawURLEncoding.EncodedLen(32768) || json.Unmarshal(reference["generation"], &generation) != nil || json.Unmarshal(reference["issuedAt"], &issued) != nil || json.Unmarshal(reference["expiresAt"], &expires) != nil {
		return invalid()
	}
	successor, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || successor == 0 || strconv.FormatUint(successor, 10) != generation {
		return invalid()
	}
	issuedAt, ok := providerCredentialsRotateTime(issued)
	if !ok {
		return invalid()
	}
	expiresAt, ok := providerCredentialsRotateTime(expires)
	if !ok {
		return invalid()
	}
	purpose := "client-secret"
	if protocol == "saml" {
		purpose = sso.SAMLSigningCredentialPurpose
	}
	binding := sso.CredentialReferenceContext{
		TenantID: string(tenant), OrganizationID: organization, ProviderID: request.ProviderID,
		Protocol: protocol, Purpose: purpose, Generation: successor, ProviderVersion: request.ExpectedVersion,
		Audience: providerCredentialsRotateOperation, EnvelopeKeyID: envelopeKey, IssuedAt: issuedAt, ExpiresAt: expiresAt,
	}
	if _, err := binding.EncryptionContext(); err != nil {
		return invalid()
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(wire) == 0 || len(wire) > 32768 || base64.RawURLEncoding.EncodeToString(wire) != encoded {
		return invalid()
	}
	defer clear(wire)
	qualified, err := ingress.ParseProviderCredentialReference(ctx, wire, binding)
	if ctx.Err() != nil {
		return ProviderCredentialsRotateRequest{}, ctx.Err()
	}
	if err != nil {
		return ProviderCredentialsRotateRequest{}, err
	}
	// The native owner resolves retained committed keys before enforcing the
	// reference lifetime for a fresh rotation. Transport must not prevent exact
	// original-command recovery merely because its encrypted ingress expired.
	if qualified.Context() != binding {
		return ProviderCredentialsRotateRequest{}, sso.ErrUnavailable
	}
	request.CredentialReference = qualified
	request.OverlapPolicy = sso.NewNoCredentialOverlapPolicy()
	if mode == "enabled-immediate" {
		request.OverlapPolicy = sso.NewEnabledNoCredentialOverlapPolicy()
	}
	request.Key = key
	return request, nil
}

func providerCredentialsRotateTime(value string) (time.Time, bool) {
	// The native reference binds the exact UTC microsecond timestamp. Reject
	// aliases instead of silently rounding or renewing encrypted-reference AAD.
	if len(value) == 0 || len(value) > len("9999-12-31T23:59:59.999999Z") {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || at != at.UTC().Truncate(time.Microsecond) || at.Format(time.RFC3339Nano) != value {
		return time.Time{}, false
	}
	return at, true
}
