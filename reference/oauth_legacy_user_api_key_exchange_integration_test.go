//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	oauth "github.com/faustbrian/go-oauth-server"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresOAuthLegacyUserAPIKeyExchangeHTTPS(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		name := "fresh"
		if upgrade {
			name = "populated-upgrade"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				apiKey: true, apiKeyUpgrade: upgrade, oauthUserAPIKeyExchange: true,
				oauthLegacyUserAPIKeyExchange: true, postgresBaseline: true,
			})
		})
	}
}

type referenceOAuthLegacyUserAPIKeyExchangePolicy struct{}

func (referenceOAuthLegacyUserAPIKeyExchangePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser &&
		r.Action == "invoice.write" && r.Resource.Type == "api-key" && r.Resource.ID == "reference-legacy" {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceOAuthUserAPIKeyExchangePolicy{}).Decide(ctx, c)
}

func configureReferenceOAuthLegacyUserAPIKeyExchange(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.APIKey == nil || c.OAuthUserAPIKeyExchange == nil || c.OAuthUserAPIKeyExchange.Protocol.APIKeyExchange == nil {
		t.Fatal("legacy exchange requires the genuine selected USER-key graph")
	}
	spec := c.APIKey.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State = "reference-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	legacy, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selected := *c.APIKey
	selected.LegacyConfiguration = legacy
	selected.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != "01ARZ3NDEKTSV4RRFFQ69G5FAV" {
			return apikey.ErrInvalid
		}
		return nil
	}
	c.APIKey = &selected
	c.OAuthUserAPIKeyExchange.Protocol.APIKeyExchange.LegacySHA256 = true
}

func (f referenceOAuthUserAPIKeyExchangeFixture) proveLegacy(t *testing.T, ctx context.Context, pool *database.Pool, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, caller apikey.Authentication, user identity.UserID) {
	t.Helper()
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	status, err := directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: otpTenant, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: otpTenant, Kind: apikey.OwnerUser, UserID: user, Version: status.AuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	random, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// Historical form bytes include significant whitespace, literal form
	// delimiters and decomposed UTF-8. SHA-256 must see exactly these bytes.
	raw := " legacy+%&=café-e\u0301-" + string(random) + "\t "
	digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte(raw)))
	if err != nil {
		t.Fatal(err)
	}
	canonical := apikey.KeyID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	spec := c.APIKey.LegacyConfiguration.Spec()
	record := apikey.Record{
		ID: canonical, Owner: owner, Version: 3, AuthorityVersion: 2,
		ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive,
		Grant:     []string{"invoice.read", "invoice.write"},
		CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond),
		ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond),
		RootID:    canonical, RootVersion: 2, Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience,
	}
	importKey, err := identity.NewIdempotencyKey([]byte("reference-oauth-legacy-user-import"))
	if err != nil {
		t.Fatal(err)
	}
	input := apikey.ImportRequest{Authentication: caller, IdempotencyKey: importKey, Record: record, Digest: digest, SourceID: "reference-import-source", SourceVersion: 7, Network: "127.0.0.1"}
	imported, err := keys.Import(ctx, input)
	if err != nil || imported.Outcome != identity.CommitOutcomeCommitted || imported.Binding.RecordID != string(canonical) {
		t.Fatal("genuine digest-only legacy USER import", err)
	}
	if repeated, err := keys.Import(ctx, input); err != nil || repeated.Binding != imported.Binding || repeated.Outcome != imported.Outcome {
		t.Fatal("legacy source import retry changed the original command", err)
	}
	source, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: canonical})
	if err != nil || source.Record.Owner.Spec() != owner.Spec() || source.Record.Version != record.Version ||
		source.Record.AuthorityVersion != record.AuthorityVersion || !slices.Equal(source.Record.Grant, record.Grant) ||
		!source.Record.CreatedAt.Equal(record.CreatedAt) || !source.Record.ExpiresAt.Equal(record.ExpiresAt) {
		t.Fatal("legacy import changed its USER owner, versions or historical grant", err)
	}
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Host == "" {
		t.Fatal("fixture issuer authority unavailable")
	}
	post := func(path string, form url.Values, requestKey string, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewBufferString(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = issuer.Host
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", origin)
		request.SetBasicAuth(url.QueryEscape(f.client.ID), url.QueryEscape(f.secret))
		if requestKey != "" {
			request.Header.Set("Idempotency-Key", requestKey)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual Reference legacy USER-key exchange HTTPS", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 131072 || response.StatusCode != want || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("Reference legacy USER-key exchange response", path, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(body, []byte(raw)) || bytes.Contains(body, []byte(f.secret)) || bytes.Contains(body, []byte(caller.Bearer.Token())) {
			t.Fatal("Reference legacy USER-key exchange response custody")
		}
		return body
	}
	exchangeForm := func(subject, kind, scope string) url.Values {
		return url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {subject}, "subject_token_type": {kind}, "requested_token_type": {oauth.AccessTokenType}, "resource": {f.client.Resource}, "scope": {scope}}
	}
	type tokenReply struct {
		AccessToken     string `json:"access_token"`
		TokenType       string `json:"token_type"`
		IssuedTokenType string `json:"issued_token_type"`
		Scope           string `json:"scope"`
		ExpiresIn       int    `json:"expires_in"`
		RefreshToken    string `json:"refresh_token"`
		IDToken         string `json:"id_token"`
	}
	exchange := func(subject, kind, scope, requestKey string) tokenReply {
		t.Helper()
		body := post("/oauth2/token", exchangeForm(subject, kind, scope), requestKey, http.StatusOK)
		var result tokenReply
		if json.Unmarshal(body, &result) != nil || result.AccessToken == "" || result.AccessToken == subject || result.TokenType != "Bearer" || result.IssuedTokenType != oauth.AccessTokenType || result.Scope != scope || result.ExpiresIn < 1 || result.ExpiresIn > 60 || result.RefreshToken != "" || result.IDToken != "" {
			t.Fatal("legacy USER-key exchange lost bounded access-only authority")
		}
		if _, err := oauth.ParseToken(result.AccessToken); err != nil {
			t.Fatal("legacy USER-key exchange did not return opaque access custody")
		}
		return result
	}
	const rootRequest = "reference-oauth-legacy-root-original"
	const childRequest = "reference-oauth-legacy-child-original"
	root := exchange(raw, oauth.APIKeyTokenType, "invoice.read invoice.write", rootRequest)
	child := exchange(root.AccessToken, oauth.AccessTokenType, "invoice.read", childRequest)
	if child.ExpiresIn > root.ExpiresIn {
		t.Fatal("legacy descendant outlived its parent")
	}
	for _, original := range []struct{ subject, kind, scope, requestKey string }{
		{raw, oauth.APIKeyTokenType, root.Scope, rootRequest},
		{root.AccessToken, oauth.AccessTokenType, child.Scope, childRequest},
	} {
		body := post("/oauth2/token", exchangeForm(original.subject, original.kind, original.scope), original.requestKey, http.StatusBadRequest)
		var result map[string]string
		if json.Unmarshal(body, &result) != nil || len(result) != 1 || result["error"] != "invalid_grant" {
			t.Fatal("original legacy exchange replay disclosed or reissued custody")
		}
	}
	introspect := func(token, scopes string, active bool) {
		t.Helper()
		body := post("/oauth2/introspect", url.Values{"token": {token}, "token_type_hint": {"access_token"}}, "", http.StatusOK)
		var result struct {
			Active   bool   `json:"active"`
			Subject  string `json:"sub"`
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
			Audience string `json:"aud"`
			Issuer   string `json:"iss"`
		}
		if json.Unmarshal(body, &result) != nil || result.Active != active {
			t.Fatal("legacy descendant introspection state")
		}
		if active {
			if len(result.Subject) != 43 || strings.Contains(result.Subject, string(user)) || result.ClientID != f.client.ID || result.Scope != scopes || result.Audience != f.client.Resource || result.Issuer != origin {
				t.Fatal("legacy introspection changed USER owner, caller or resource")
			}
			return
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || string(fields["active"]) != "false" {
			t.Fatal("inactive legacy descendant retained metadata")
		}
	}
	var rootLineage oauth.UserAPIKeyResourceLineage
	for i, token := range []tokenReply{root, child} {
		introspect(token.AccessToken, token.Scope, true)
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if err != nil || principal.RequireScope("invoice.read") != nil || principal.Owner().Spec() != owner.Spec() || principal.APIKeyActor() != canonical || principal.TenantID() != otpTenant || principal.ClientID() != f.client.ID || principal.ClientVersion() != f.client.Version || principal.Resource() != f.client.Resource {
			t.Fatal("actual legacy descendant resource authorization", err)
		}
		if i == 1 && principal.RequireScope("invoice.write") == nil {
			t.Fatal("narrowed legacy descendant retained write permission")
		}
		lineage := principal.Lineage()
		if lineage.RootID != record.RootID || lineage.RootVersion != record.RootVersion || lineage.Depth != uint8(i+1) || !principal.ValidUntil().After(principal.ReadStartedAt()) || principal.ValidUntil().After(principal.ReadStartedAt().Add(20*time.Second)) {
			t.Fatal("legacy descendant lost original root or bounded validity")
		}
		if i == 0 {
			rootLineage = lineage
			if lineage.ParentID != string(canonical) || lineage.ParentTokenType != oauth.APIKeyTokenType {
				t.Fatal("legacy access lost its original API-key parent")
			}
		} else if lineage.ParentID != rootLineage.TokenID || lineage.ParentTokenType != oauth.AccessTokenType {
			t.Fatal("legacy descendant lost its actual OAuth parent")
		}
	}
	// An OAuth parent is narrower than its imported source: withdrawing one
	// branch must leave independent branches and fresh source exchange usable.
	{
		authorize := func(token tokenReply, depth uint8, parentID, parentType string) oauth.UserAPIKeyResourceLineage {
			t.Helper()
			introspect(token.AccessToken, token.Scope, true)
			principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
			if err != nil || principal.RequireScope("invoice.read") != nil || principal.Owner().Spec() != owner.Spec() || principal.APIKeyActor() != canonical || principal.TenantID() != otpTenant || principal.ClientID() != f.client.ID || principal.ClientVersion() != f.client.Version || principal.Resource() != f.client.Resource {
				t.Fatal("live legacy branch lost resource authority", err)
			}
			lineage := principal.Lineage()
			if lineage.RootID != record.RootID || lineage.RootVersion != record.RootVersion || lineage.Depth != depth || lineage.ParentID != parentID || lineage.ParentTokenType != parentType {
				t.Fatal("live legacy branch changed its original source or actual parent")
			}
			if token.Scope == "invoice.read" && principal.RequireScope("invoice.write") == nil {
				t.Fatal("narrowed live legacy branch regained write authority")
			}
			return lineage
		}
		const parentRequest = "reference-oauth-legacy-parent-revoke-original"
		const childRequest = "reference-oauth-legacy-parent-revoke-child-original"
		const siblingRequest = "reference-oauth-legacy-parent-revoke-sibling-original"
		const siblingChildRequest = "reference-oauth-legacy-parent-revoke-sibling-child-original"
		parent := exchange(raw, oauth.APIKeyTokenType, "invoice.read invoice.write", parentRequest)
		descendant := exchange(parent.AccessToken, oauth.AccessTokenType, "invoice.read", childRequest)
		sibling := exchange(raw, oauth.APIKeyTokenType, "invoice.read invoice.write", siblingRequest)
		siblingChild := exchange(sibling.AccessToken, oauth.AccessTokenType, "invoice.read", siblingChildRequest)
		parentLineage := authorize(parent, 1, string(canonical), oauth.APIKeyTokenType)
		authorize(descendant, 2, parentLineage.TokenID, oauth.AccessTokenType)
		siblingLineage := authorize(sibling, 1, string(canonical), oauth.APIKeyTokenType)
		authorize(siblingChild, 2, siblingLineage.TokenID, oauth.AccessTokenType)
		if parentLineage.TokenID == siblingLineage.TokenID {
			t.Fatal("independent legacy branches shared an OAuth parent")
		}
		for range 2 {
			body := post("/oauth2/revoke", url.Values{"token": {parent.AccessToken}, "token_type_hint": {"access_token"}}, "", http.StatusOK)
			if len(body) != 0 {
				t.Fatal("owning-client legacy parent revocation returned custody")
			}
		}
		for _, token := range []tokenReply{parent, descendant} {
			introspect(token.AccessToken, "", false)
			principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
			if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != "" {
				t.Fatal("revoked OAuth parent retained branch resource authority", err)
			}
		}
		denial := post("/oauth2/token", exchangeForm(parent.AccessToken, oauth.AccessTokenType, "invoice.read"), "reference-oauth-legacy-revoked-parent-fresh", http.StatusBadRequest)
		var denied map[string]string
		if json.Unmarshal(denial, &denied) != nil || len(denied) != 1 || denied["error"] != "invalid_grant" {
			t.Fatal("revoked OAuth parent did not deny a fresh descendant exchange")
		}
		authorize(sibling, 1, string(canonical), oauth.APIKeyTokenType)
		authorize(siblingChild, 2, siblingLineage.TokenID, oauth.AccessTokenType)
		freshSiblingChild := exchange(sibling.AccessToken, oauth.AccessTokenType, "invoice.read", "reference-oauth-legacy-live-sibling-fresh-child")
		authorize(freshSiblingChild, 2, siblingLineage.TokenID, oauth.AccessTokenType)
		freshSourceBranch := exchange(raw, oauth.APIKeyTokenType, "invoice.read", "reference-oauth-legacy-live-source-fresh-branch")
		authorize(freshSourceBranch, 1, string(canonical), oauth.APIKeyTokenType)
		type exchangeRows struct{ grants, artifacts, effects, commands, mappings int }
		countExchangeRows := func() exchangeRows {
			t.Helper()
			var rows exchangeRows
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM oauth_store.grants WHERE tenant_id=$1 AND client_id=$2),
 (SELECT count(*) FROM oauth_store.artifacts a JOIN oauth_store.grants g USING(grant_id) WHERE g.tenant_id=$1 AND g.client_id=$2),
 (SELECT count(*) FROM oauth_store.effects e JOIN oauth_store.grants g USING(grant_id) WHERE e.tenant_id=$1 AND g.client_id=$2),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth-server.token'),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND route_id='identity.oauth-server.token')`,
				string(otpTenant), f.client.ID).Scan(&rows.grants, &rows.artifacts, &rows.effects, &rows.commands, &rows.mappings); err != nil {
				t.Fatal("read durable legacy exchange counts", err)
			}
			return rows
		}
		beforeReplay := countExchangeRows()
		for _, original := range []struct{ subject, kind, scope, requestKey string }{
			{raw, oauth.APIKeyTokenType, parent.Scope, parentRequest},
			{parent.AccessToken, oauth.AccessTokenType, descendant.Scope, childRequest},
			{raw, oauth.APIKeyTokenType, sibling.Scope, siblingRequest},
			{sibling.AccessToken, oauth.AccessTokenType, siblingChild.Scope, siblingChildRequest},
		} {
			body := post("/oauth2/token", exchangeForm(original.subject, original.kind, original.scope), original.requestKey, http.StatusBadRequest)
			var result map[string]string
			if json.Unmarshal(body, &result) != nil || len(result) != 1 || result["error"] != "invalid_grant" {
				t.Fatal("parent-revocation branch replay disclosed or reissued custody")
			}
		}
		if countExchangeRows() != beforeReplay {
			t.Fatal("parent-revocation branch replay changed durable issuance or request custody")
		}
	}
	unchanged, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: canonical})
	if err != nil || unchanged.Record.Status != apikey.KeyActive || unchanged.Record.Version != record.Version || unchanged.Record.AuthorityVersion != record.AuthorityVersion || !slices.Equal(unchanged.Record.Grant, record.Grant) {
		t.Fatal("legacy exchange changed its immutable source authority", err)
	}
	revokeKey, err := identity.NewIdempotencyKey([]byte("reference-oauth-legacy-root-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := keys.Revoke(ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: revokeKey, KeyID: canonical, ExpectedVersion: record.Version, Network: "127.0.0.1"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine legacy root withdrawal", err)
	}
	for _, token := range []tokenReply{root, child} {
		introspect(token.AccessToken, "", false)
		principal, err := features.VerifyOAuthUserAPIKeyAccess(ctx, oauth.ResourceVerifyRequest{AccessToken: token.AccessToken, Scope: "invoice.read"})
		if !errors.Is(err, oauth.ErrInvalidResourceToken) || principal.Owner().Spec().UserID != "" || principal.APIKeyActor() != "" {
			t.Fatal("withdrawn legacy root retained descendant resource authority", err)
		}
	}
	current, err := keys.Get(ctx, apikey.GetRequest{Authentication: caller, KeyID: canonical})
	if err != nil || current.Record.Status != apikey.KeyRevoked || current.Record.Version != record.Version+1 || len(current.Record.Grant) != 0 {
		t.Fatal("legacy root withdrawal lost the tombstone", err)
	}
}
