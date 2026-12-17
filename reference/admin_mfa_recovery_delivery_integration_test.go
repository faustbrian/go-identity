//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceAdminMFARecoveryDeliveryContextKey struct{}

// Before the administrative operation this delegates ordinary setup messages
// unchanged. Once armed it captures every sender invocation, not only messages
// matching an expected address/body, so an incorrectly selected sibling fails.
type referenceAdminMFARecoveryDeliveryCapture struct {
	mu       sync.Mutex
	fallback delivery.Sender
	active   bool
	attempts []delivery.Attempt
}

func selectReferenceAdminMFARecoveryDeliveryCapture(ctx context.Context, deps *reference.ReferenceDependencies) context.Context {
	capture := &referenceAdminMFARecoveryDeliveryCapture{fallback: deps.DeliverySender}
	deps.DeliverySender = capture
	return context.WithValue(ctx, referenceAdminMFARecoveryDeliveryContextKey{}, capture)
}

func (c *referenceAdminMFARecoveryDeliveryCapture) Send(ctx context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
	c.mu.Lock()
	if !c.active {
		c.mu.Unlock()
		return c.fallback.Send(ctx, attempt)
	}
	if len(c.attempts) >= 4 {
		c.mu.Unlock()
		return delivery.DeliveryResult{}, delivery.ErrUnavailable
	}
	c.attempts = append(c.attempts, attempt)
	c.mu.Unlock()
	return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
}

func (c *referenceAdminMFARecoveryDeliveryCapture) begin() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active = true
}

func (c *referenceAdminMFARecoveryDeliveryCapture) observed() []delivery.Attempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]delivery.Attempt(nil), c.attempts...)
}

func (c *referenceAdminMFARecoveryDeliveryCapture) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.attempts)
	c.attempts = nil
}

// This exercises the configured native claim/decrypt/send/complete path. The
// sender is the local test capture boundary, not external email delivery or
// capability redemption. Sensitive body/token/address values are never logged.
func proveReferenceAdminMFARecoveryDelivery(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, config reference.StoreConfiguration, issue *reference.AdminMFARecoveryIssueService, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference, receipt identity.CommandResult, request session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey) {
	t.Helper()
	capture, ok := ctx.Value(referenceAdminMFARecoveryDeliveryContextKey{}).(*referenceAdminMFARecoveryDeliveryCapture)
	if !ok || capture == nil {
		t.Fatal("selected administrative recovery delivery capture is unavailable")
	}
	defer capture.clear()
	s := intent.Spec()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(receipt.Binding.CommandID))
	if err != nil {
		t.Fatal("original recovery issue correlation is invalid")
	}
	original := mfa.AdminMFARecoveryCapabilitySpec{
		TenantID: s.TenantID, UserID: s.UserID, IssueCommandID: receipt.Binding.CommandID,
		ResetCommandID: s.ResetCommandID, ResetFactorAuthorityVersion: s.ResetFactorAuthorityVersion,
		ResetCascadeID: s.ResetCascadeID, ResetCascadeGeneration: s.ResetCascadeGeneration,
		IdentifierKind: s.IdentifierKind, IdentifierID: s.IdentifierID,
		IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion,
	}
	var effect, recipient string
	var userAuthorityWire, identifierAuthorityWire, credentialAuthorityWire string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT d.effect_id,i.canonical_value,c.capability_id,c.signed_issued_at,c.expires_at,
u.authority_version::text,u.identifier_version::text,u.credential_version::text
FROM identity.delivery_intents d
JOIN public.capability_identity_one_use c ON c.tenant_id=d.tenant_id AND c.origin_command_id=$3 AND c.subject_id=d.subject_id
JOIN identity.users u ON u.tenant_id=d.tenant_id AND u.user_id=d.subject_id
JOIN identity.identifiers i ON i.tenant_id=u.tenant_id AND i.user_id=u.user_id AND i.identifier_id=$4
WHERE d.tenant_id=$1 AND d.subject_id=$2 AND d.command_id=$5 AND d.effect_index=0
AND d.purpose='identity.admin.mfa-recovery-issue' AND d.state='planned'
AND c.purpose='identity.mfa.admin-account-recovery' AND c.max_uses=1 AND c.uses=0 AND c.state='issued'
AND d.expires_at=c.expires_at AND i.kind='email' AND i.verified AND i.verification_state=2
AND i.version=$6 AND i.verification_version=$7`,
		string(s.TenantID), string(s.UserID), string(receipt.Binding.CommandID), string(s.IdentifierID), command, s.IdentifierVersion, s.VerificationVersion).
		Scan(&effect, &recipient, &original.CapabilityID, &original.IssuedAt, &original.ExpiresAt,
			&userAuthorityWire, &identifierAuthorityWire, &credentialAuthorityWire); err != nil {
		t.Fatal("observe original one-use grant and exact approved verified delivery channel")
	}
	original.UserAuthorityVersion = parseReferenceAdminMFARecoveryVersion(t, userAuthorityWire)
	original.IdentifierAuthorityVersion = parseReferenceAdminMFARecoveryVersion(t, identifierAuthorityWire)
	original.CredentialAuthorityVersion = parseReferenceAdminMFARecoveryVersion(t, credentialAuthorityWire)
	issuedUTC, expiresUTC := original.IssuedAt.Location() == time.UTC, original.ExpiresAt.Location() == time.UTC
	// The native recovery profile requires canonical UTC time.Time values, not
	// merely equivalent instants. pgx's default timestamptz scan uses time.Unix
	// without a ScanLocation override; normalize the independently loaded times
	// as the native issuance and capability decoding owners already do.
	original.IssuedAt, original.ExpiresAt = original.IssuedAt.UTC(), original.ExpiresAt.UTC()
	if !issuedUTC || !expiresUTC {
		t.Logf("canonicalized database grant timestamp locations (issued_utc=%t expires_utc=%t)", issuedUTC, expiresUTC)
	}
	if original.ExpiresAt.Sub(original.IssuedAt) != config.AdminMFARecoveryIssue.TTL || !original.ExpiresAt.After(time.Now()) {
		t.Fatal("original recovery capability is not within its selected short lifetime")
	}
	siblings := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY deployment,tenant_id,effect_id),'[]'::jsonb)::text
FROM identity.delivery_intents d WHERE tenant_id<>$1 OR effect_id<>$2`, string(s.TenantID), effect).Scan(&snapshot); err != nil {
			t.Fatal("observe sibling delivery custody without disclosing it")
		}
		return snapshot
	}
	beforeSiblings := siblings()
	capture.begin()
	processed, err := workers.ProcessDeliveryOne(ctx, 0)
	if err != nil || !processed.Claimed || string(processed.IntentID) != effect || processed.Completion.Commit != delivery.CommitCommitted || processed.Completion.State != delivery.StateAccepted {
		t.Fatal("native recovery delivery did not commit its exact captured sender submission")
	}
	observed := capture.observed()
	defer clear(observed)
	if len(observed) != 1 {
		t.Fatal("native worker delivered zero or multiple recovery messages")
	}
	attempt := observed[0]
	if attempt.Validate() != nil || string(attempt.TenantID) != string(s.TenantID) || string(attempt.IntentID) != effect || attempt.IdempotencyKey != effect ||
		attempt.Generation != 1 || attempt.Channel != delivery.ChannelEmail || attempt.Recipient != recipient || attempt.ContentType != "text/plain" || !attempt.ValidUntil.Equal(original.ExpiresAt) {
		t.Fatal("native delivery substituted the tenant, sibling intent, verified channel or expiry")
	}
	if !strings.HasPrefix(attempt.Body, "Recover: ") {
		t.Fatal("captured recovery message did not use the selected rendered template")
	}
	link, err := url.Parse(strings.TrimPrefix(attempt.Body, "Recover: "))
	if err != nil || link.User != nil || link.Fragment != "" {
		t.Fatal("captured recovery message has an invalid protected link")
	}
	query := link.Query()
	token := query.Get("token")
	if token == "" || len(query) != 1 || len(query["token"]) != 1 {
		t.Fatal("captured recovery message did not carry exactly one capability")
	}
	link.RawQuery = ""
	if link.String() != config.AdminMFARecoveryIssue.Endpoint {
		t.Fatal("captured recovery message substituted the approved endpoint")
	}
	profile, err := mfa.NewAdminMFARecoveryCapabilityProfile(mfa.AdminMFARecoveryCapabilityProfileConfig{
		Issuer: config.AdminMFARecoveryIssue.Issuer.Crypto.Issuer, Audience: config.AdminMFARecoveryIssue.Issuer.Audience,
	})
	if err != nil {
		t.Fatal("selected native recovery capability profile is unavailable")
	}
	now := time.Now().UTC()
	grant, err := capability.Verify(ctx, token, config.AdminMFARecoveryIssue.Issuer.Crypto.Resolver,
		capability.VerifyOptions{Issuer: config.AdminMFARecoveryIssue.Issuer.Crypto.Issuer, Now: now, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatalf("captured capability verification failed (signature=%t key_resolution=%t expired=%t not_yet_valid=%t invalid_token=%t)",
			errors.Is(err, capability.ErrInvalidSignature), errors.Is(err, capability.ErrKeyResolution), errors.Is(err, capability.ErrExpired),
			errors.Is(err, capability.ErrNotYetValid), errors.Is(err, capability.ErrInvalidToken))
	}
	if profile.Authorize(grant, original, now) != nil {
		expected, expectedErr := profile.Payload(original)
		if expectedErr != nil {
			t.Fatalf("captured capability expected native scope is invalid (issued_utc=%t expires_utc=%t issued_whole_second=%t expires_whole_second=%t)",
				original.IssuedAt.Location() == time.UTC, original.ExpiresAt.Location() == time.UTC, original.IssuedAt.Nanosecond() == 0, original.ExpiresAt.Nanosecond() == 0)
		}
		// Classify only field names, never payloads, identities or digest values.
		want, got := reflect.ValueOf(expected), reflect.ValueOf(grant.Payload())
		var mismatches []string
		for i := 0; i < want.NumField(); i++ {
			if !reflect.DeepEqual(want.Field(i).Interface(), got.Field(i).Interface()) {
				mismatches = append(mismatches, want.Type().Field(i).Name)
			}
		}
		t.Fatalf("captured capability native scope mismatch (fields=%v before_issued=%t expired=%t envelope_present=%t)",
			mismatches, now.Before(original.IssuedAt), !now.Before(original.ExpiresAt), grant.EnvelopeDigest() != ([32]byte{}))
	}
	if replay, err := issue.Issue(ctx, request, csrf, key, intent, approval, "127.0.0.1"); err != nil || !reflect.DeepEqual(replay, receipt) {
		t.Fatal("post-dispatch keyed retry did not retain the original issuance receipt")
	}
	if again, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || again.Claimed || len(capture.observed()) != 1 || siblings() != beforeSiblings {
		t.Fatal("keyed retry redelivered recovery material or touched sibling delivery custody")
	}
	var accepted, attempts, grants int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND effect_id=$2 AND command_id=$3 AND subject_id=$4 AND state='submitted'),
(SELECT count(*) FROM identity.delivery_attempt_history WHERE tenant_id=$1 AND effect_id=$2),
(SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$5 AND capability_id=$6 AND max_uses=1 AND uses=0 AND state='issued')`,
		string(s.TenantID), effect, command, string(s.UserID), string(receipt.Binding.CommandID), original.CapabilityID).Scan(&accepted, &attempts, &grants); err != nil || accepted != 1 || attempts != 1 || grants != 1 {
		t.Fatal("captured sender submission did not preserve exactly one accepted delivery, attempt and unused original grant")
	}
}
