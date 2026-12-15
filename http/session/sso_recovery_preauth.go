package sessionhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// SSORecoveryPreAuthConfig selects the native grant-bound browser bootstrap.
// PolicyID and PolicyVersion are the trusted initiation authorization policy,
// not the request's expected SSO enforcement revision. Owner is borrowed and
// must remain concurrency-safe and alive for the handler lifetime.
type SSORecoveryPreAuthConfig struct {
	Owner         SSORecoveryPreAuthOwner
	PolicyID      string
	PolicyVersion uint64
}

// SSORecoveryPreAuthRequest preserves one original grant-bound start. CommandID
// is server-random and tenant/origin come only from trusted network resolution.
// Organization and PolicyVersion merely corroborate native scope; Proof grants
// no authority until independently verified by the native owner.
type SSORecoveryPreAuthRequest struct {
	CommandID      identity.CommandID
	TenantID       identity.TenantID
	OrganizationID string
	PolicyVersion  uint64
	Origin         string
	Proof          capability.Proof
}

// SSORecoveryPreAuthResult retains original scoped flow metadata and borrowed
// reveal-once delivery. Reveal must invoke its callback synchronously at most
// once, honor ctx and the original request deadline, and never reconstruct or
// retry disclosure. Only a fresh error-free native commitment may reveal.
// The callback context and token are borrowed only during that callback; normal
// Reveal cleanup may close its child context before returning successfully.
type SSORecoveryPreAuthResult struct {
	CommandID     identity.CommandID
	CommitOutcome identity.CommitOutcome
	Flow          session.PreAuthTransaction
	Replayed      bool
	RetryAfter    time.Duration
	Reveal        func(context.Context, func(context.Context, session.Token, http.Cookie) error) error
}

// SSORecoveryPreAuthOwner calls the real native BeginBreakGlassRecovery once
// after shared IP admission. It must verify the original grant and enforce the
// exact organization, recipient, policy, purpose and tenant before preparing an
// isolated recovery flow. It cannot consume the grant or issue any session.
type SSORecoveryPreAuthOwner interface {
	BeginSSORecoveryPreAuth(context.Context, SSORecoveryPreAuthRequest) (SSORecoveryPreAuthResult, error)
}

func validSSORecoveryPreAuthConfig(c SSORecoveryPreAuthConfig, origin identityhttp.Origin, now time.Time) bool {
	if preAuthNil(c.Owner) {
		return false
	}
	_, err := session.NewSSORecoveryPreAuthTransaction(session.SSORecoveryPreAuthTransactionSpec{
		Transaction: session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Intent: session.PreAuthIntent{TenantID: "configuration", Purpose: session.PreAuthSSORecovery, Action: session.SSORecoveryPreAuthAction, Origin: string(origin), PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, Nonce: [32]byte{1}}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Version: 1},
		Scope:       session.SSORecoveryPreAuthScope{OrganizationID: "configuration", RecipientID: "configuration", PolicyVersion: 1, CapabilityID: "configuration"},
	})
	return err == nil
}

// RequestDecoder has already rejected duplicate and case-alias members. Exact
// names here preserve a closed selection even though other methods use maps.
func decodeSSORecoveryPreAuth(body map[string]json.RawMessage) (SSORecoveryPreAuthRequest, error) {
	var request SSORecoveryPreAuthRequest
	if len(body) != 4 {
		return request, identityhttp.ErrInvalidInput
	}
	var proof string
	if json.Unmarshal(body["organizationID"], &request.OrganizationID) != nil || json.Unmarshal(body["policyVersion"], &request.PolicyVersion) != nil || json.Unmarshal(body["proof"], &proof) != nil {
		return SSORecoveryPreAuthRequest{}, identityhttp.ErrInvalidInput
	}
	// This is only transport shape; the native owner must verify the complete
	// signed capability before selecting its recipient or scoped flow.
	if !ssoRecoveryOrganizationID(request.OrganizationID) || request.PolicyVersion == 0 || request.PolicyVersion == ^uint64(0) || len(proof) == 0 || len(proof) > capability.DefaultLimits().MaxTokenBytes {
		return SSORecoveryPreAuthRequest{}, identityhttp.ErrInvalidInput
	}
	var err error
	request.Proof, err = capability.ParseProof(proof, capability.DefaultLimits())
	if err != nil {
		return SSORecoveryPreAuthRequest{}, identityhttp.ErrInvalidInput
	}
	return request, nil
}

func ssoRecoveryOrganizationID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	// Match the native scoped-flow authority-key profile without normalizing
	// the corroborating organization supplied by the browser.
	for i := range len(id) {
		if id[i] < 33 || id[i] > 126 {
			return false
		}
	}
	return true
}

func handleSSORecoveryPreAuth(w http.ResponseWriter, r *http.Request, a *preAuthAttempt, request SSORecoveryPreAuthRequest, c SSORecoveryPreAuthConfig, now func() time.Time, reject func(http.ResponseWriter, *http.Request, error)) {
	id, err := identity.NewCommandID()
	if err != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	request.CommandID, a.out.CommandID = id, id
	a.out.CommitOutcome = "unknown"
	out, err := c.Owner.BeginSSORecoveryPreAuth(r.Context(), request)
	if out.CommandID == id {
		a.out.CommitOutcome = logoutOutcome(out.CommitOutcome)
	}
	if err != nil || out.CommandID != id || r.Context().Err() != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Replayed {
		if out.CommandID == id && out.CommitOutcome == identity.CommitOutcomeConflict {
			reject(w, r, getFailure{status: 409, code: "conflict"})
		} else if out.CommandID == id && out.CommitOutcome == identity.CommitOutcomeInProgress {
			reject(w, r, getFailure{status: 409, code: "in_progress", retry: out.RetryAfter})
		} else {
			reject(w, r, identityhttp.ErrUnavailable)
		}
		return
	}
	spec, err := out.Flow.SSORecoveryBindings()
	binding := spec.Transaction.Binding
	if err != nil || !ssoRecoveryPreAuthFlowMatches(spec, request, c) || out.Flow.CheckSSORecovery(now(), binding, spec.Scope, spec.Transaction.Cookie) != nil || out.Reveal == nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	a.out.FlowID, a.out.IssuedAt, a.out.ExpiresAt = binding.ID, binding.IssuedAt, binding.ExpiresAt
	var cookie http.Cookie
	calls := 0
	err = out.Reveal(r.Context(), func(ctx context.Context, token session.Token, actual http.Cookie) error {
		calls++
		if calls != 1 {
			return identityhttp.ErrUnavailable
		}
		current := now()
		remaining := binding.ExpiresAt.Sub(current) / time.Second
		if ctx == nil || ctx.Err() != nil || r.Context().Err() != nil || remaining < 1 || out.Flow.CheckSSORecovery(current, binding, spec.Scope, spec.Transaction.Cookie) != nil || !ssoRecoveryPreAuthCookieMatches(actual, current, binding.ExpiresAt) {
			return identityhttp.ErrUnavailable
		}
		wire, err := token.Reveal()
		if err != nil {
			return identityhttp.ErrUnavailable
		}
		if _, err := session.ParseToken(wire); err != nil {
			return identityhttp.ErrUnavailable
		}
		if ctx.Err() != nil || r.Context().Err() != nil || !now().Before(binding.ExpiresAt) {
			return identityhttp.ErrUnavailable
		}
		actual.Value = wire
		cookie = actual
		return nil
	})
	current := now()
	remaining := binding.ExpiresAt.Sub(current) / time.Second
	// Reveal's child context is borrowed only during its callback. Reference
	// closes that child on normal return; the request and original flow expiry
	// still own delivery of the staged cookie after successful Reveal.
	if err != nil || calls != 1 || cookie.Value == "" || r.Context().Err() != nil || remaining < 1 || out.Flow.CheckSSORecovery(current, binding, spec.Scope, spec.Transaction.Cookie) != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	cookie.MaxAge = int(min(int64(cookie.MaxAge), int64(remaining)))
	a.cookie, a.out.Issued = cookie.String(), true
	sendPreAuth(w, a, http.StatusOK, "")
}

func ssoRecoveryPreAuthFlowMatches(spec session.SSORecoveryPreAuthTransactionSpec, request SSORecoveryPreAuthRequest, c SSORecoveryPreAuthConfig) bool {
	if spec.Scope.OrganizationID != request.OrganizationID || spec.Scope.PolicyVersion != request.PolicyVersion {
		return false
	}
	binding := spec.Transaction.Binding
	intent := binding.Intent
	if intent.TenantID != request.TenantID || intent.Origin != request.Origin || intent.PolicyID != c.PolicyID || intent.PolicyVersion != c.PolicyVersion {
		return false
	}
	if intent.Purpose != session.PreAuthSSORecovery || intent.Action != session.SSORecoveryPreAuthAction || intent.CallbackURL != "" || intent.Remember != (session.RememberPolicy{}) || intent.IdentifierBinding != ([32]byte{}) {
		return false
	}
	return spec.Transaction.Version == 1 && binding.ExpiresAt.Sub(binding.IssuedAt) == 5*time.Minute
}

func ssoRecoveryPreAuthCookieMatches(cookie http.Cookie, now, expires time.Time) bool {
	if cookie.Name != "__Host-identity_sso_recovery_flow" || cookie.Value != "" || cookie.Path != "/" || cookie.Domain != "" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		return false
	}
	if cookie.MaxAge < 1 || cookie.MaxAge > 300 || cookie.Expires.IsZero() || cookie.Expires.After(expires) || !cookie.Expires.After(now) {
		return false
	}
	// Compare raw attributes before String: net/http can silently discard
	// unsupported fields, which must not conceal a malformed native delivery.
	return cookie.Raw == "" && cookie.RawExpires == "" && len(cookie.Unparsed) == 0 && !cookie.Partitioned && !cookie.Quoted
}

func ssoRecoveryPreAuthWire(wire *identityhttp.WireOperation) *identityhttp.WireOperation {
	var definition map[string]any
	if wire == nil || json.Unmarshal(wire.Definition, &definition) != nil {
		return nil
	}
	media := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	media["schema"] = map[string]any{"oneOf": []any{media["schema"], map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"method", "organizationID", "policyVersion", "proof"},
		"properties": map[string]any{
			"method":         map[string]any{"const": "sso-recovery"},
			"organizationID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$"},
			"policyVersion":  map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(^uint64(0) - 1)},
			"proof":          map[string]any{"type": "string", "minLength": 1, "maxLength": capability.DefaultLimits().MaxTokenBytes, "writeOnly": true, "description": "Original signed grant; native verification remains authoritative. Body only, never URL, headers or cookies."},
		},
	}}}
	definition["description"] = definition["description"].(string) + " Explicit sso-recovery requires the original grant, organization and expected enforcement policy revision. It uses native grant-bound recovery preparation only, never the default profile, remember, callback, identifier, account-set or browser-device issuance. A fresh acknowledged native commitment delivers only the separate five-minute Strict recovery flow cookie. It does not consume the grant or issue a user or recovery session."
	header := definition["responses"].(map[string]any)["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
	header["description"] = header["description"].(string) + " The explicit sso-recovery method instead delivers only __Host-identity_sso_recovery_flow: Secure, HttpOnly, host-only, Path=/, SameSite=Strict, at most five minutes."
	data, err := json.Marshal(definition)
	if err != nil {
		return nil
	}
	return &identityhttp.WireOperation{Definition: data}
}

func (SSORecoveryPreAuthConfig) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.SSORecoveryPreAuthConfig(redacted)")
}
func (SSORecoveryPreAuthConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SSORecoveryPreAuthConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SSORecoveryPreAuthRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.SSORecoveryPreAuthRequest(redacted)")
}
func (SSORecoveryPreAuthRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SSORecoveryPreAuthRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SSORecoveryPreAuthResult) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.SSORecoveryPreAuthResult(redacted)")
}
func (SSORecoveryPreAuthResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (SSORecoveryPreAuthResult) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
