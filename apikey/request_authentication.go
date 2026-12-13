package apikey

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RequestHeader preserves one original field occurrence, including its name's
// case. The transport must supply the complete header set without First/Get,
// merging duplicates or selecting a credential. Value is sensitive input only;
// the adapter never retains it in a result. Callers must not log its fields.
type RequestHeader struct{ Name, Value string }

// AuthenticatorConfig selects api_key.session_authentication.enabled/header
// independently of the server-selected verification profile. Header is one
// lowercase ASCII field name of 1..64 bytes; authorization, cookies, forwarding
// and other configured credential fields cannot be selected. CompetingHeaders
// declares additional credential channels; Authorization, Proxy-Authorization
// and Cookie are always competing. Any such occurrence alongside the selected
// header denies, even when its value is empty. No cookie fallback is performed.
//
// Verifier and Clock are borrowed and must be concurrency-safe. Clock is trusted
// local time within Configuration's clock budget, never a request timestamp.
// DebitAmount is zero for unlimited profiles and positive for quota profiles.
// Construction performs no I/O and starts no work. All source calls require the
// caller's bounded context and are never retried, reconciled or fallen back.
type AuthenticatorConfig struct {
	Enabled          bool
	Header           string
	CompetingHeaders []string
	Configuration    Configuration
	DebitAmount      uint64
	Verifier         AtomicVerifier
	Clock            interface{ Now() time.Time }
}

// AuthenticatorAdapter admits one configured API-key header and converts only
// its own original AtomicVerifier success into an opaque request principal.
// It installs no route/middleware and creates no session, token, cookie, cache,
// journal or background worker. Concurrent calls share no adapter-owned state.
type AuthenticatorAdapter struct{ config AuthenticatorConfig }

// NewAuthenticatorAdapter freezes explicit transport/profile selection. A
// disabled adapter ignores request headers entirely, without invoking Verifier.
func NewAuthenticatorAdapter(c AuthenticatorConfig) (*AuthenticatorAdapter, error) {
	if c.Configuration.Validate() != nil || !c.Configuration.AllowsVerification() || !requestHeaderName(c.Header) || reservedRequestAuthenticationHeader(c.Header) || len(c.CompetingHeaders) > 16 || projectionNil(c.Verifier) || projectionNil(c.Clock) {
		return nil, ErrInvalid
	}
	quota := c.Configuration.spec.Quota
	validDebit := quota == QuotaUnlimited && c.DebitAmount == 0 || quota == QuotaTokenBucket && c.DebitAmount > 0 && c.DebitAmount <= c.Configuration.spec.TokenBucket.Capacity
	if !validDebit {
		return nil, ErrInvalid
	}
	for i, header := range c.CompetingHeaders {
		if !requestHeaderName(header) || header == c.Header || slices.Contains(c.CompetingHeaders[:i], header) {
			return nil, ErrInvalid
		}
	}
	c.Header = strings.Clone(c.Header)
	c.CompetingHeaders = slices.Clone(c.CompetingHeaders)
	for i, header := range c.CompetingHeaders {
		c.CompetingHeaders[i] = strings.Clone(header)
	}
	return &AuthenticatorAdapter{config: c}, nil
}

// RequestAuthenticationRequest carries one original attempt, complete header
// occurrences and exact trusted tenant/candidate selection. No user/owner
// override is accepted. RequiredPermissions is bytewise sorted/duplicate-free.
// Inputs are borrowed only during Authenticate and must not mutate concurrently.
// Retrying must preserve the original attempt and exact request; this adapter
// never creates an attempt ID or retries an ambiguous debit itself.
type RequestAuthenticationRequest struct {
	AttemptID           VerificationAttemptID
	TenantID            identity.TenantID
	Candidate           KeyID
	Headers             []RequestHeader
	RequiredPermissions []string
}

// RequestAuthenticationResult separates historical attempt/debit metadata from
// usable request authority. Selected is false only when disabled or when no
// configured header occurred. On any failure Principal is invalid and
// Verification.Result is absent. Verification retains the original recovery
// binding, never a secret; changing it cannot change the private Principal.
type RequestAuthenticationResult struct {
	Selected     bool
	Verification AtomicVerificationResult
	Principal    RequestPrincipal
}

// Authenticate invokes VerifyAndConsume exactly once for an admitted header.
// Its result must match this original tenant, attempt, profile, candidate and
// required permissions. Organization keys, expired/historical success, malformed
// source results and any error grant no principal. PossibleDebit preserves the
// original attempt/status binding and returns ErrDebitOutcomeUnknown; callers
// reconcile through AtomicVerifier, never by starting a replacement attempt.
func (a *AuthenticatorAdapter) Authenticate(ctx context.Context, r RequestAuthenticationRequest) (RequestAuthenticationResult, error) {
	if a == nil {
		return RequestAuthenticationResult{}, ErrInvalid
	}
	if !a.config.Enabled {
		return RequestAuthenticationResult{}, nil
	}
	wire, selected, err := a.credential(r.Headers)
	out := RequestAuthenticationResult{Selected: selected}
	if err != nil || !selected {
		return out, err
	}
	if ctx == nil {
		return out, ErrInvalid
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || ctx.Done() == nil {
		return out, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if a.config.Clock.Now().IsZero() {
		return out, ErrInvalid
	}
	request := AtomicVerificationRequest{AttemptID: r.AttemptID, TenantID: r.TenantID, Candidate: r.Candidate,
		ConfigurationID: a.config.Configuration.spec.ID, ConfigurationRevision: a.config.Configuration.spec.Revision,
		RequiredPermissions: r.RequiredPermissions, DebitAmount: a.config.DebitAmount}
	if a.config.Configuration.spec.Algorithm == AlgorithmLegacySHA256V1 {
		request.LegacySecret, err = ParseLegacySecret(wire)
	} else {
		request.Secret, err = ParseSecret(wire)
	}
	if err != nil || request.Validate(a.config.Configuration) != nil {
		return out, ErrInvalid
	}
	request.RequiredPermissions = slices.Clone(request.RequiredPermissions)
	verification, sourceErr := a.config.Verifier.VerifyAndConsume(ctx, request)
	// Retain attributable history even when it cannot confer request authority.
	// A separate private clone below prevents mutation of this public observation
	// or the borrowed source result from changing the admitted principal.
	observation := verification
	observation.Result = nil
	out.Verification = cloneProjectionResult(observation)
	if verification.AttemptID == request.AttemptID && verification.State == VerificationAttemptPossibleDebit {
		return out, ErrDebitOutcomeUnknown{AttemptID: request.AttemptID}
	}
	if sourceErr != nil {
		return out, sourceErr
	}
	if verification.AttemptID != request.AttemptID {
		return out, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	now := a.config.Clock.Now()
	if !a.admits(verification, request, now) {
		return out, ErrDenied
	}
	private := cloneProjectionResult(verification)
	out.Principal = RequestPrincipal{state: &requestPrincipal{done: ctx.Done(), deadline: deadline, configuration: a.config.Configuration, verification: private}}
	out.Verification = cloneProjectionResult(verification)
	return out, nil
}

func (a *AuthenticatorAdapter) admits(v AtomicVerificationResult, request AtomicVerificationRequest, now time.Time) bool {
	if v.Validate() != nil || v.Result == nil || v.Result.ValidateAt(a.config.Configuration, now) != nil || v.Result.Owner.spec.Kind != OwnerUser || v.Original.TenantID != request.TenantID || v.Result.Owner.spec.TenantID != request.TenantID || request.Candidate != "" && v.Result.Record.ID != request.Candidate {
		return false
	}
	if a.config.Configuration.spec.Quota == QuotaUnlimited && v.State != VerificationAttemptNotApplicable || a.config.Configuration.spec.Quota == QuotaTokenBucket && v.State != VerificationAttemptDebited {
		return false
	}
	if v.State == VerificationAttemptDebited && (v.Quota.TokenBucketPolicy != a.config.Configuration.spec.TokenBucket || v.Quota.ObservedAt.Before(v.Result.ReadStartedAt) || v.Quota.ObservedAt.After(now)) {
		return false
	}
	return projectionSubset(request.RequiredPermissions, v.Result.Grant)
}

// credential bounds work before parsing/copying. The 128-occurrence/64KiB
// admission envelope bounds this adapter's complete-set scan. The public
// identity.apikey.session-authenticate.request.v1 HeaderValues contract limits
// this transport to 1024 credential bytes, even though the storage-neutral
// legacy verifier separately accepts more. Exceeding either admission bound
// denies before any lookup or quota debit.
func (a *AuthenticatorAdapter) credential(headers []RequestHeader) (string, bool, error) {
	if len(headers) > 128 {
		return "", false, ErrInvalid
	}
	bytesLeft := 64 * 1024
	count := 0
	competing := false
	wire := ""
	for _, h := range headers {
		if len(h.Name) == 0 || len(h.Name) > 64 || len(h.Name) > bytesLeft {
			return "", count != 0, ErrInvalid
		}
		bytesLeft -= len(h.Name)
		if len(h.Value) > bytesLeft {
			return "", count != 0, ErrInvalid
		}
		bytesLeft -= len(h.Value)
		for i := range len(h.Name) {
			if h.Name[i] >= 128 {
				return "", count != 0, ErrInvalid
			}
		}
		name := strings.ToLower(h.Name)
		if !requestHeaderName(name) {
			return "", count != 0, ErrInvalid
		}
		if name == a.config.Header {
			count++
			wire = h.Value
		}
		if name == "authorization" || name == "proxy-authorization" || name == "cookie" || slices.Contains(a.config.CompetingHeaders, name) {
			competing = true
		}
	}
	if count == 0 {
		return "", false, nil
	}
	if count != 1 || competing || len(wire) == 0 || len(wire) > 1024 {
		return "", true, ErrInvalid
	}
	for i := range len(wire) {
		if wire[i] <= 0x20 || wire[i] == 0x7f || wire[i] == ',' {
			return "", true, ErrInvalid
		}
	}
	return wire, true, nil
}

func requestHeaderName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, c := range []byte(name) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func reservedRequestAuthenticationHeader(name string) bool {
	return name == "authorization" || name == "proxy-authorization" || name == "proxy-authenticate" || name == "cookie" || name == "set-cookie" || name == "forwarded" || name == "via" || name == "x-real-ip" || strings.HasPrefix(name, "x-forwarded-")
}

// RequestPrincipal has private immutable provenance from one admitted source
// invocation. Zero is invalid. Copies retain the same original validity; there
// is no public constructor from a caller-assembled verification or recovery
// result. Cancel the original request context when the request ends; cancellation
// or its deadline ends authority even inside the source freshness window. It is
// for the current request only, not sessions, tokens or caches.
type RequestPrincipal struct{ state *requestPrincipal }
type requestPrincipal struct {
	done          <-chan struct{}
	deadline      time.Time
	configuration Configuration
	verification  AtomicVerificationResult
}

// Authorize checks exact tenant, original freshness/key expiry and the current
// narrowed grant, without another verification/debit/authority read. It returns
// a true USER subject, never a key creator or an organization impersonation.
func (p RequestPrincipal) Authorize(tenant identity.TenantID, required []string, now time.Time) (authorization.Subject, error) {
	if p.state == nil || !now.Before(p.state.deadline) || !validPermissions(required) {
		return authorization.Subject{}, ErrDenied
	}
	select {
	case <-p.state.done:
		return authorization.Subject{}, ErrDenied
	default:
	}
	v := p.state.verification.Result
	if v == nil || v.Owner.spec.Kind != OwnerUser || tenant != v.Owner.spec.TenantID || v.ValidateAt(p.state.configuration, now) != nil || !projectionSubset(required, v.Grant) {
		return authorization.Subject{}, ErrDenied
	}
	return authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(v.Owner.spec.UserID)}, nil
}

// ValidUntil returns the original earliest evidence/key/request deadline, or
// zero for an invalid principal. It is metadata, not an authority check.
func (p RequestPrincipal) ValidUntil() time.Time {
	if p.state == nil {
		return time.Time{}
	}
	v := p.state.verification.Result
	limit := v.ValidUntil
	if !v.Record.ExpiresAt.IsZero() && v.Record.ExpiresAt.Before(limit) {
		limit = v.Record.ExpiresAt
	}
	if p.state.deadline.Before(limit) {
		limit = p.state.deadline
	}
	return limit
}

// Verification returns a defensive copy of the exact historical provenance,
// including original attempt/debit/owner/key/configuration versions and window.
// Copying or reconciling this observation does not produce fresh authority.
func (p RequestPrincipal) Verification() AtomicVerificationResult {
	if p.state == nil {
		return AtomicVerificationResult{}
	}
	return cloneProjectionResult(p.state.verification)
}

func (RequestHeader) Format(s fmt.State, _ rune)   { io.WriteString(s, "apikey.RequestHeader(redacted)") }
func (RequestHeader) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (AuthenticatorConfig) Format(s fmt.State, _ rune) {
	io.WriteString(s, "apikey.AuthenticatorConfig(redacted)")
}
func (AuthenticatorConfig) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (RequestAuthenticationRequest) Format(s fmt.State, _ rune) {
	io.WriteString(s, "apikey.RequestAuthenticationRequest(redacted)")
}
func (RequestAuthenticationRequest) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (RequestAuthenticationResult) Format(s fmt.State, _ rune) {
	io.WriteString(s, "apikey.RequestAuthenticationResult(redacted)")
}
func (RequestAuthenticationResult) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (RequestPrincipal) Format(s fmt.State, _ rune) {
	io.WriteString(s, "apikey.RequestPrincipal(redacted)")
}
func (RequestPrincipal) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
