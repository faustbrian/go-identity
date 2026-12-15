package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func nativeAccessInputFixture(t *testing.T) (*LinkService, providerAccessTokenInput, rpPreparedTokenSet) {
	t.Helper()
	s, grant, now := accessVaultFixture(t, 2, []byte("fixture-refresh-not-access"))
	op := kernel.OAuthAccountAccessTokenRegistration().Operation
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: id, TenantID: grant.Binding.TenantID, UserID: grant.Binding.UserID, ActorID: identity.ActorID(grant.Binding.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(grant.Binding.AccountID), PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id)}
	account := kernel.ProviderAccountAdmission{Account: identity.Account{ID: grant.Binding.AccountID, TenantID: b.TenantID, UserID: b.UserID, Provider: grant.Binding.ProviderID, Issuer: grant.Binding.Issuer, Subject: "provider-subject", Version: grant.Binding.AccountVersion}, SocialLinkVersion: grant.Binding.SocialLinkVersion,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: "provider-credential", TenantID: b.TenantID, UserID: b.UserID, Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}}
	input := newProviderAccessTokenInput(b, account, grant, []string{"read_user"}, now, now.Add(10*time.Second))
	return s, input, grant
}

func TestProviderAccessTokenInputRetainsOriginalGrantWithoutCredentials(t *testing.T) {
	_, input, grant := nativeAccessInputFixture(t)
	if !input.matchesGrant(grant) || !input.validAt(input.Started) || input.validAt(input.ValidUntil) || input.validAt(input.Started.Add(-time.Nanosecond)) {
		t.Fatal("original vault generation or exclusive admission lifetime changed")
	}
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	if bytes.Contains(wire, grant.Ciphertext) || bytes.Contains(wire, []byte("Ciphertext")) || bytes.Contains(wire, []byte("fixture-access-only")) || bytes.Contains(wire, []byte("fixture-refresh-not-access")) {
		t.Fatal("retained request input includes credentials or recoverable vault ciphertext")
	}
	var restored providerAccessTokenInput
	if err := json.Unmarshal(wire, &restored); err != nil || !restored.matchesGrant(grant) || restored.account() != input.account() || restored.binding() != input.binding() {
		t.Fatal("safe retained metadata did not preserve the exact original selection", err)
	}
	for name, change := range map[string]func(*rpPreparedTokenSet){
		"generation":      func(p *rpPreparedTokenSet) { p.Version++; p.SocialConnectionVersion++ },
		"account version": func(p *rpPreparedTokenSet) { p.Binding.AccountVersion++ },
		"link version":    func(p *rpPreparedTokenSet) { p.Binding.SocialLinkVersion++ },
		"expiry":          func(p *rpPreparedTokenSet) { p.AccessExpiresAt = p.AccessExpiresAt.Add(time.Second) },
		"scope":           func(p *rpPreparedTokenSet) { p.GrantedScopes = []string{"write"} },
		"ciphertext": func(p *rpPreparedTokenSet) {
			p.Ciphertext = slices.Clone(p.Ciphertext)
			p.Ciphertext[len(p.Ciphertext)-1] ^= 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := grant
			change(&changed)
			if restored.matchesGrant(changed) {
				t.Fatal("historical request accepted a successor or changed original grant")
			}
		})
	}
}

func TestProviderAccessTokenCommandBindsExactClosedSelection(t *testing.T) {
	_, input, _ := nativeAccessInputFixture(t)
	fields, err := input.commandFields()
	if err != nil || len(fields) != 5 {
		t.Fatal("closed command field mapping unavailable", err)
	}
	want := map[string]identity.FeatureValue{
		"account-version":     {Kind: identity.FeatureUint64, Uint64: input.Account.Version},
		"social-link-version": {Kind: identity.FeatureUint64, Uint64: input.SocialLink},
		"vault-generation":    {Kind: identity.FeatureUint64, Uint64: input.GrantVersion},
		"refresh-policy":      {Kind: identity.FeatureText, Text: "stored-only"},
		"scope-digest":        {Kind: identity.FeatureBytes, Bytes: input.ScopeDigest[:]},
	}
	for _, field := range fields {
		expected, ok := want[field.Name]
		if !ok || field.Value.Kind != expected.Kind || field.Value.Uint64 != expected.Uint64 || field.Value.Text != expected.Text || !bytes.Equal(field.Value.Bytes, expected.Bytes) {
			t.Fatal("native command lost an exact bound selection")
		}
		delete(want, field.Name)
	}
	if len(want) != 0 {
		t.Fatal("native command omitted a required bound selection")
	}
}

func TestProviderAccessTokenInputAADBindsOriginalIntentAndConfiguration(t *testing.T) {
	s, input, _ := nativeAccessInputFixture(t)
	s.requestKey.Namespace = "test.access"
	b := input.binding()
	k := kernel.RequestKeyPreparationBinding{Namespace: s.requestKey.Namespace, Scope: kernel.RequestKeyScope{TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind, Method: "POST", RouteID: b.OperationID},
		Feature: kernel.OAuthAccountAccessTokenRegistration(), PolicyVersion: b.PolicyVersion, IntentDigest: sha256.Sum256([]byte("original-selection")), Admission: kernel.RequestKeyAdmission{CommandID: b.CommandID, FingerprintKeyVersion: 1}}
	aad, err := s.providerAccessTokenInputAAD(k)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := s.sealRP(t.Context(), aad, []byte("safe original metadata"))
	if err != nil {
		t.Fatal(err)
	}
	k.IntentDigest[0] ^= 1
	other, err := s.providerAccessTokenInputAAD(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.openRP(t.Context(), other, wire, rpMaximumTokenCiphertext); err == nil {
		t.Fatal("different request intent opened original admission metadata")
	}
}

func TestProviderAccessTokenReceiptNeverSelectsASuccessor(t *testing.T) {
	_, input, _ := nativeAccessInputFixture(t)
	r := identity.CommandResult{Binding: input.binding(), Outcome: identity.CommitOutcomeCommitted, AuditEventID: "fixture-audit-event", Feature: &identity.FeatureReceipt{Operation: kernel.OAuthAccountAccessTokenRegistration().Operation, BeforeVersion: input.GrantVersion, AfterVersion: input.GrantVersion}}
	if err := validateProviderAccessTokenReceipt(input, r); err != nil {
		t.Fatal("exact committed receipt denied", err)
	}
	for _, change := range []func(*identity.CommandResult){
		func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown },
		func(r *identity.CommandResult) { r.Binding.CommandID = "other-command" },
		func(r *identity.CommandResult) { r.Feature = nil },
		func(r *identity.CommandResult) { receipt := *r.Feature; receipt.AfterVersion++; r.Feature = &receipt },
		func(r *identity.CommandResult) {
			receipt := *r.Feature
			receipt.BeforeVersion++
			receipt.AfterVersion++
			r.Feature = &receipt
		},
	} {
		changed := r
		change(&changed)
		if err := validateProviderAccessTokenReceipt(input, changed); err == nil {
			t.Fatal("changed or uncertain historical result authorized access disclosure")
		}
	}
}

func TestProviderAccessTokenRequestRequiresExplicitStoredPolicyAndOwnedScope(t *testing.T) {
	scopes, err := oauth.NewScopeSet([]string{"read_user"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("fixture-access-request"))
	if err != nil {
		t.Fatal(err)
	}
	r := ProviderAccessTokenRequest{Access: oauth.AccessTokenRequest{Account: "account-a", Scopes: scopes, Refresh: oauth.StoredAccessTokenOnly(), IdempotencyKey: key}, TenantID: "tenant-a", Origin: "https://application.example",
		Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant-a", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-a"}, Action: "identity.account.access-token", Resource: authorization.Resource{Type: "identity.account", ID: "account-a"}}}}
	if r.validateScope(r.Origin) != nil {
		t.Fatal("exact native request scope rejected")
	}
	r.Access.Refresh = oauth.RefreshPolicy{}
	if r.validateScope(r.Origin) == nil {
		t.Fatal("implicit or unsupported refresh policy admitted")
	}
}

type nativeAccessRateFixture struct {
	err   error
	scope ProviderAccessTokenRateScope
}

func (r *nativeAccessRateFixture) AdmitProviderAccessToken(_ context.Context, scope ProviderAccessTokenRateScope) error {
	r.scope = scope
	return r.err
}

func TestProviderAccessTokenRateDenialHasNoSuccessfulAdmission(t *testing.T) {
	link, input, _ := nativeAccessInputFixture(t)
	rate := &nativeAccessRateFixture{err: identity.ForbiddenError{}}
	service := &ProviderAccessTokenService{link: link, rate: rate}
	err := service.admitRate(t.Context(), input.account())
	if _, denied := errors.AsType[identity.ForbiddenError](err); !denied {
		t.Fatal("known native rate denial did not deny disclosure")
	}
	if rate.scope.TenantID != input.Account.TenantID || rate.scope.UserID != input.Account.UserID || rate.scope.Account != input.Account.ID || rate.scope.ProviderID != input.Account.Provider {
		t.Fatal("native rate admission did not use the converged owned-account scope")
	}
	rate.err = errors.New("synthetic rate authority failure")
	if _, unavailable := errors.AsType[identity.UnavailableError](service.admitRate(t.Context(), input.account())); !unavailable {
		t.Fatal("unknown native rate outcome did not fail closed")
	}
}
