package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// RateConfig borrows one concurrency-safe strong rate store and a prompt,
// trusted concurrent clock. Namespace is immutable deployment rate identity;
// changing it resets budgets. MaximumDuration is 1ms..2s. No process-local
// fallback, background work or store ownership is introduced.
type RateConfig struct {
	Shared          ratelimit.StrictBackend
	Namespace       string
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Rate is the single owner of issuer-scoped HTTP endpoint budgets.
type Rate struct {
	service                                                  *ratelimit.StrictService
	config                                                   RateConfig
	issuer                                                   string
	tokenIP, tokenClient, protocolIP, protocolClient, tenant ratelimit.Policy
}

// NewRate validates borrowed strong admission dependencies without storage IO.
func NewRate(c RateConfig, issuer string) (*Rate, error) {
	if c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 2*time.Second || issuer == "" {
		return nil, identityhttp.ErrInvalidInput
	}
	l := &Rate{config: c, issuer: issuer}
	var err error
	if _, err = l.key("ip", "validation"); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	if l.service, err = ratelimit.NewStrictService(c.Shared); err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	policy := func(id string, capacity uint64) ratelimit.Policy {
		p, _ := ratelimit.NewPolicy(ratelimit.PolicySpec{ID: id, Revision: "identity-oauth-http-1", Algorithm: ratelimit.TokenBucket, Capacity: capacity, Period: time.Minute, Consistency: ratelimit.ConsistencyStrong})
		return p
	}
	// These are the identity endpoint catalog's rate.oauth-token/rate.protocol
	// buckets, not provider-dependent tuning. Refresh-family limits belong to
	// the unselected refresh profile and must not be approximated with token text.
	l.tokenIP, l.tokenClient = policy("oauth-token-ip", 120), policy("oauth-token-client", 60)
	l.protocolIP, l.protocolClient, l.tenant = policy("oauth-protocol-ip", 240), policy("oauth-protocol-client", 120), policy("oauth-protocol-tenant", 600)
	return l, nil
}

func (l *Rate) key(kind, value string) (ratelimit.Key, error) {
	// Length framing isolates equal client IDs in distinct issuers without
	// placing raw credential, network or tenant data in primitive diagnostics.
	digest := sha256.Sum256([]byte(strconv.Itoa(len(l.issuer)) + ":" + l.issuer + value))
	return ratelimit.NewKey(ratelimit.KeySpec{Namespace: l.config.Namespace, Version: "1", Subject: ratelimit.Subject{Kind: kind, Value: hex.EncodeToString(digest[:])}, Hash: true})
}

// AdmitIP consumes the ordinary token or shared introspection/revocation bucket.
func (l *Rate) AdmitIP(ctx context.Context, facts identityhttp.NetworkFacts, action string) (time.Duration, error) {
	if !facts.Valid() {
		return 0, identityhttp.ErrInvalidInput
	}
	var p ratelimit.Policy
	switch action {
	case "token":
		p = l.tokenIP
	case "introspect", "revoke":
		p = l.protocolIP
	default:
		return 0, identityhttp.ErrInvalidInput
	}
	return l.admit(ctx, p, "ip", facts.ClientIP().String())
}

// AdmitBrowserAuthorization admits GET authorize and POST continue through the
// existing rate.protocol IP240/minute and optional issuer-tenant600/minute
// buckets. facts must come from the trusted HTTPS issuer network resolver.
// The browser's client_id is not client authentication, so no authenticated-
// client bucket is consumed. Admission is ordered, not a refund transaction:
// the IP debit remains if the tenant bucket later denies or becomes unavailable.
func (l *Rate) AdmitBrowserAuthorization(ctx context.Context, facts identityhttp.NetworkFacts) (time.Duration, error) {
	return l.admitProtocolNetwork(ctx, facts)
}

// AdmitUserInfo consumes the same issuer protocol IP and optional tenant
// budgets for bearer-only UserInfo. An opaque bearer supplies no authenticated
// client identifier and never selects a token or authenticated-client bucket.
func (l *Rate) AdmitUserInfo(ctx context.Context, facts identityhttp.NetworkFacts) (time.Duration, error) {
	return l.admitProtocolNetwork(ctx, facts)
}

func (l *Rate) admitProtocolNetwork(ctx context.Context, facts identityhttp.NetworkFacts) (time.Duration, error) {
	if !facts.Valid() || facts.Scheme() != "https" || !l.ValidIssuer(facts.Origin()) {
		return 0, identityhttp.ErrInvalidInput
	}
	retry, err := l.admit(ctx, l.protocolIP, "ip", facts.ClientIP().String())
	if err != nil || facts.Realm() != identityhttp.RealmTenant {
		return retry, err
	}
	return l.admit(ctx, l.tenant, "tenant", string(facts.TenantID()))
}

// ValidIssuer prevents device handlers from borrowing another issuer's budgets.
func (l *Rate) ValidIssuer(issuer string) bool {
	return l != nil && l.service != nil && l.issuer == issuer
}

// AdmitDeviceAuthorization isolates device issuance from other protocol traffic.
func (l *Rate) AdmitDeviceAuthorization(ctx context.Context, network string) (time.Duration, error) {
	return l.admit(ctx, l.protocolIP, "device-authorization-ip", network)
}

// AdmitDevicePoll isolates polling from the ordinary token IP budget.
func (l *Rate) AdmitDevicePoll(ctx context.Context, network string) (time.Duration, error) {
	return l.admit(ctx, l.tokenIP, "device-poll-ip", network)
}

// AdmitClient is reached only after native client authentication. An earlier
// IP debit remains on later denial; admission is not a refund transaction or
// reusable authentication proof. Both protocol routes share the same buckets.
func (l *Rate) AdmitClient(ctx context.Context, facts identityhttp.NetworkFacts, action, client string) (time.Duration, error) {
	if !facts.Valid() || client == "" || len(client) > 128 {
		return 0, identityhttp.ErrInvalidInput
	}
	var p ratelimit.Policy
	switch action {
	case "token":
		p = l.tokenClient
	case "introspect", "revoke":
		p = l.protocolClient
	default:
		return 0, identityhttp.ErrInvalidInput
	}
	retry, err := l.admit(ctx, p, "client", client)
	if err != nil || action == "token" || facts.Realm() != identityhttp.RealmTenant {
		return retry, err
	}
	return l.admit(ctx, l.tenant, "tenant", string(facts.TenantID()))
}

func (l *Rate) admit(ctx context.Context, p ratelimit.Policy, kind, value string) (retry time.Duration, err error) {
	defer func() {
		if recover() != nil {
			retry, err = 0, identityhttp.ErrRateUnavailable
		}
	}()
	if ctx == nil {
		return 0, identityhttp.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, l.config.MaximumDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := l.config.Now()
	if now.IsZero() {
		return 0, identityhttp.ErrRateUnavailable
	}
	key, err := l.key(kind, value)
	if err != nil {
		return 0, identityhttp.ErrRateUnavailable
	}
	out, err := l.service.Admit(ctx, ratelimit.Request{Policy: p, Key: key, Cost: 1, Now: now})
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if errors.Is(err, ratelimit.ErrRejected) {
		return min(max(out.RetryAfter, time.Second), time.Hour), identityhttp.ErrRateLimited
	}
	if err != nil || !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
