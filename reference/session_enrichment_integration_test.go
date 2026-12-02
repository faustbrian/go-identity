//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

type referenceSessionEnrichmentProof struct {
	enabled bool
	mu      sync.Mutex
	source  session.Session
	calls   int
	label   string
}

func TestReferenceServerNativeSessionEnrichment(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		name := "unselected"
		if enabled {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			proof := &referenceSessionEnrichmentProof{enabled: enabled, label: "First display label"}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionEnrichment: proof})
		})
	}
}

func (p *referenceSessionEnrichmentProof) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.HTTPSession == nil || c.Session == nil {
		t.Fatal("display proof requires genuine session HTTP composition")
	}
	if p.enabled {
		c.HTTPSession.Enrichment = &sessionhttp.GetEnrichmentConfig{
			Provider: p,
			Config: session.EnrichmentConfig{
				Schema:          session.EnrichmentSchema{Version: 7, FieldNames: []string{"label", "userID"}, MaxBytes: 128},
				MaximumDuration: time.Second,
				FailurePolicy:   session.EnrichmentFail,
			},
		}
	}
}

func (p *referenceSessionEnrichmentProof) Enrich(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.Enrichment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if err := ctx.Err(); err != nil {
		return session.Enrichment{}, err
	}
	_, bounded := ctx.Deadline()
	if !bounded || !reflect.DeepEqual(source, p.source) || schema.Version != 7 || !reflect.DeepEqual(schema.FieldNames, []string{"label", "userID"}) || schema.MaxBytes != 128 {
		return session.Enrichment{}, errors.New("display callback lost admitted source or schema")
	}
	return session.Enrichment{Values: []string{p.label, "Display user label"}}, nil
}

func (p *referenceSessionEnrichmentProof) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *referenceSessionEnrichmentProof) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if p.callCount() != 0 {
		t.Fatal("graph composition or native signup/signin invoked display enrichment")
	}
	owner, err := features.Sessions()
	if err != nil || len(cookies) != 1 || csrf == "" {
		t.Fatal("genuine password signin did not deliver session and synchronizer custody")
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || cookies[0].Name != attributes.Name {
		t.Fatal("genuine password signin did not deliver the selected session cookie")
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("genuine password signin delivered an unusable session cookie")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("genuine password signin lost native credential custody")
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	before, err := owner.Get(ctx, request)
	if err != nil || !before.Authenticated || before.ValidateAt(time.Now()) != nil {
		t.Fatal("genuine password session did not retain native active admission")
	}
	bindings, err := before.Session.Bindings()
	if err != nil || bindings.UserID != user || string(bindings.TenantID) != otpTenant {
		t.Fatal("genuine password session lost its registered owner")
	}
	p.mu.Lock()
	p.source = before.Session
	p.mu.Unlock()
	read := func(selected []*http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range selected {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual display-selected session HTTPS read failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result sessionhttp.GetResponse
		var shape map[string]json.RawMessage
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != http.StatusOK || json.Unmarshal(payload, &result) != nil || json.Unmarshal(payload, &shape) != nil {
			t.Fatal("actual display-selected session response unavailable or malformed")
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("display-selected GET changed session cookie state or response caching")
		}
		if _, flattened := shape["label"]; flattened {
			t.Fatal("display label escaped its nested enrichment envelope")
		}
		if _, flattened := shape["userID"]; flattened {
			t.Fatal("display user label escaped its nested enrichment envelope")
		}
		if !result.Authenticated && (result.Principal != nil || result.Session != nil || result.Enrichment != nil) {
			t.Fatal("denied session disclosed identity or display data")
		}
		return result
	}
	if read(nil).Authenticated || p.callCount() != 0 {
		t.Fatal("absent session invoked display enrichment or authenticated")
	}
	var first sessionhttp.GetResponse
	for index, label := range []string{"First display label", "Updated display label"} {
		p.mu.Lock()
		p.label = label
		p.mu.Unlock()
		current := read(cookies)
		if !current.Authenticated || current.Principal == nil || current.Principal.UserID != user || string(current.Principal.TenantID) != otpTenant || current.Session == nil || current.Session.ID != bindings.SessionID {
			t.Fatal("display enrichment replaced genuine principal or session metadata")
		}
		wantCalls := 0
		if p.enabled {
			wantCalls = index + 1
			if current.Enrichment == nil || current.Enrichment.SchemaVersion != "7" || !reflect.DeepEqual(current.Enrichment.Values, map[string]string{"label": label, "userID": "Display user label"}) {
				t.Fatal("selected display fields were omitted, cached or not isolated")
			}
		} else if current.Enrichment != nil {
			t.Fatal("unselected session read disclosed enrichment")
		}
		if p.callCount() != wantCalls {
			t.Fatal("display enrichment did not run exactly once per selected authenticated GET")
		}
		if index == 0 {
			first = current
		} else if !reflect.DeepEqual(current.Principal, first.Principal) || !reflect.DeepEqual(current.Session, first.Session) || current.NeedsRefresh != first.NeedsRefresh || !reflect.DeepEqual(current.RefreshEligibleAt, first.RefreshEligibleAt) {
			t.Fatal("recomputed display changed the live authenticated HTTP projection")
		}
	}
	after, err := owner.Get(ctx, request)
	if err != nil || !after.Authenticated || after.ValidateAt(time.Now()) != nil || !reflect.DeepEqual(after.Session, before.Session) || after.NeedsRefresh != before.NeedsRefresh || !after.RefreshEligibleAt.Equal(before.RefreshEligibleAt) {
		t.Fatal("display reads changed native session, authority, activity or refresh state")
	}
	count := p.callCount()
	logoutRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/signout", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	logoutRequest.Header.Set("Content-Type", "application/json")
	logoutRequest.Header.Set("Origin", origin)
	logoutRequest.Header.Set("X-CSRF-Token", csrf)
	for _, cookie := range cookies {
		logoutRequest.AddCookie(cookie)
	}
	response, err := client.Do(logoutRequest)
	if err != nil {
		t.Fatal("display-selected native session logout HTTPS request failed")
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	var logout sessionhttp.SignOutResponse
	if readErr != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != http.StatusOK || json.Unmarshal(payload, &logout) != nil || !logout.SignedOut || logout.CommitOutcome != "committed" || len(response.Cookies()) != 1 || response.Cookies()[0].MaxAge != -1 {
		t.Fatal("display selection broke actual native session logout")
	}
	if p.callCount() != count || read(cookies).Authenticated || read(nil).Authenticated || p.callCount() != count {
		t.Fatal("logout or a denied session invoked enrichment or retained authentication")
	}
	denied, err := owner.Get(ctx, request)
	if err != nil || denied.Authenticated {
		t.Fatal("native logout did not revoke the actual issued session")
	}
}
