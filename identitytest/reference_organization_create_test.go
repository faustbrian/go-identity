package identitytest_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestReferenceOrganizationCreateLoopback is the child entry point of the
// isolated Reference fixture. The host obtains both current bearer credentials
// from its real verified users and passes them only through the input pipe.
func TestReferenceOrganizationCreateLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_STDIN") != "1" {
		t.Skip("no isolated Reference organization fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, OwnerBearer, OutsiderBearer, Owner, Tenant, Member string
		RemoveMember                                                            bool
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &fixture) != nil || fixture.OwnerBearer == "" || fixture.OutsiderBearer == "" || fixture.OwnerBearer == fixture.OutsiderBearer || fixture.Owner == "" || fixture.Tenant == "" {
		t.Fatal("invalid isolated organization fixture input")
	}
	if fixture.RemoveMember && fixture.Member == "" {
		t.Fatal("member removal requires the actual member-admission fixture")
	}
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid Reference loopback trust")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal("cannot generate isolated organization name")
	}
	key := "identitytest-org-" + hex.EncodeToString(nonce[:])
	request := identitytest.OrganizationCreateRequest{Client: client, Origin: origin.String(), Bearer: fixture.OwnerBearer,
		Name: "Isolated organization fixture", Slug: key, RequestKey: key}
	type outcome struct {
		Committed      bool               `json:"committed"`
		CommitOutcome  string             `json:"commitOutcome"`
		CommandID      identity.CommandID `json:"commandID"`
		OrganizationID string             `json:"organizationID"`
		MemberID       string             `json:"memberID"`
		BeforeVersion  uint64             `json:"beforeVersion"`
		AfterVersion   uint64             `json:"afterVersion"`
		Recovery       *struct {
			CommandID identity.CommandID `json:"commandID"`
			ActorID   string             `json:"actorID"`
			UserID    string             `json:"userID"`
			TenantID  string             `json:"tenantID"`
		} `json:"recovery"`
	}
	create := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationCreate(t, ctx, request)
		if err != nil {
			t.Fatal("native organization create dialog did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 ||
			!result.Committed || result.CommitOutcome != "committed" || result.BeforeVersion != 0 || result.AfterVersion != 1 || result.Recovery == nil ||
			result.Recovery.CommandID != result.CommandID || result.Recovery.UserID != fixture.Owner || result.Recovery.TenantID != fixture.Tenant {
			t.Fatalf("native organization create did not commit for the original actor (HTTP %d)", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
			t.Fatal("native command ID is not canonical")
		}
		if _, err := identity.ParseSubjectID(result.OrganizationID); err != nil {
			t.Fatal("native organization ID is not canonical")
		}
		return result
	}
	first, replay := create(), create()
	if first.CommandID != replay.CommandID || first.OrganizationID != replay.OrganizationID {
		t.Fatal("replay did not return the same committed organization and command")
	}
	updateRequest := identitytest.OrganizationUpdateRequest{Client: client, Origin: origin.String(), Bearer: fixture.OwnerBearer,
		OrganizationID: first.OrganizationID, OrganizationVersion: first.AfterVersion,
		Name: "Updated isolated organization fixture", Slug: key + "-updated", RequestKey: key + "-update"}
	update := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationUpdate(t, ctx, updateRequest)
		if err != nil {
			t.Fatal("native organization update dialog did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 ||
			!result.Committed || result.CommitOutcome != "committed" || result.OrganizationID != first.OrganizationID || result.BeforeVersion != 1 || result.AfterVersion != 2 || result.Recovery == nil ||
			result.Recovery.CommandID != result.CommandID || result.Recovery.UserID != fixture.Owner || result.Recovery.TenantID != fixture.Tenant {
			t.Fatalf("native organization update did not commit for the original actor (HTTP %d)", response.StatusCode)
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || result.CommandID == first.CommandID {
			t.Fatal("native organization update did not return a new canonical command ID")
		}
		return result
	}
	// The retry goes through the organization-save fixture operation, which
	// must recover the original update rather than commit another one.
	save := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationSave(t, ctx, updateRequest)
		if err != nil {
			t.Fatal("native organization save dialog did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.Cookies()) != 0 ||
			!result.Committed || result.CommitOutcome != "committed" || result.OrganizationID != first.OrganizationID || result.BeforeVersion != 1 || result.AfterVersion != 2 {
			t.Fatalf("native organization save did not return the committed update (HTTP %d)", response.StatusCode)
		}
		return result
	}
	updated, retried := update(), save()
	if updated.CommandID != retried.CommandID || retried.Recovery == nil || *updated.Recovery != *retried.Recovery {
		t.Fatal("save retry did not return the same committed command and recovery")
	}
	for _, reader := range []struct {
		bearer string
		owner  bool
	}{{fixture.OwnerBearer, true}, {fixture.OutsiderBearer, false}} {
		get, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/organization/get?organizationID="+url.QueryEscape(first.OrganizationID), nil)
		if err != nil {
			t.Fatal("cannot construct exact organization read")
		}
		get.Header.Set("Authorization", "Bearer "+reader.bearer)
		response, err := client.Do(get)
		if err != nil {
			t.Fatal("real Reference organization read failed")
		}
		var read struct {
			Organization *struct {
				ID, Name, Slug string
				Version        uint64
			} `json:"organization"`
		}
		if readReferenceConsumerJSON(response, &read) != nil || len(response.Cookies()) != 0 {
			t.Fatal("invalid native organization read response")
		}
		if reader.owner {
			if response.StatusCode != http.StatusOK || read.Organization == nil || read.Organization.ID != first.OrganizationID ||
				read.Organization.Name != updateRequest.Name || read.Organization.Slug != updateRequest.Slug || read.Organization.Version != 2 {
				t.Fatal("owner could not read the updated native organization or retry repeated its effect")
			}
		} else if (response.StatusCode != http.StatusForbidden && response.StatusCode != http.StatusNotFound) || read.Organization != nil {
			t.Fatal("native read did not deny the nonmember")
		}
	}
	if fixture.Member == "" {
		t.Log("identitytest organization create verified")
		return // The earlier external create/update fixture does not select member admission.
	}
	memberRequest := identitytest.OrganizationMemberAddRequest{Client: client, Origin: origin.String(), Bearer: fixture.OwnerBearer,
		OrganizationID: first.OrganizationID, OrganizationVersion: updated.AfterVersion, UserID: fixture.Member,
		Role: "member", RequestKey: key + "-member"}
	add := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationMemberAdd(t, ctx, memberRequest)
		if err != nil {
			t.Fatal("native organization member add did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.Cookies()) != 0 ||
			!result.Committed || result.CommitOutcome != "committed" || result.OrganizationID != first.OrganizationID || result.MemberID != fixture.Member ||
			result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.ActorID != fixture.Owner ||
			result.Recovery.UserID != fixture.Member || result.Recovery.TenantID != fixture.Tenant {
			t.Fatalf("native organization member add did not commit the selected membership (HTTP %d, outcome %q)", response.StatusCode, result.CommitOutcome)
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || result.CommandID == updated.CommandID {
			t.Fatal("member add did not return a distinct native command")
		}
		return result
	}
	added, repeated := add(), add()
	if added.CommandID != repeated.CommandID || added.BeforeVersion != repeated.BeforeVersion || added.AfterVersion != repeated.AfterVersion || *added.Recovery != *repeated.Recovery {
		t.Fatal("unchanged member add request did not return its original result")
	}
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/organization/get?organizationID="+url.QueryEscape(first.OrganizationID), nil)
	if err != nil {
		t.Fatal("cannot construct the new member's ordinary organization read")
	}
	get.Header.Set("Authorization", "Bearer "+fixture.OutsiderBearer)
	response, err := client.Do(get)
	if err != nil {
		t.Fatal("new member's ordinary organization read failed")
	}
	var read struct {
		Organization struct {
			ID, Name string
			Version  uint64
		} `json:"organization"`
		Membership struct {
			UserID, Role string
			Version      uint64
		} `json:"membership"`
	}
	if readReferenceConsumerJSON(response, &read) != nil || response.StatusCode != http.StatusOK || read.Organization.ID != first.OrganizationID ||
		read.Organization.Name != updateRequest.Name || read.Organization.Version != updated.AfterVersion+1 || read.Membership.UserID != fixture.Member ||
		read.Membership.Role != "member" || read.Membership.Version != 1 {
		t.Fatal("new member could not read the committed organization and its original membership")
	}
	if !fixture.RemoveMember {
		t.Log("identitytest organization create verified")
		return
	}
	removeRequest := identitytest.OrganizationMemberRemoveRequest{Client: client, Origin: origin.String(), Bearer: fixture.OwnerBearer,
		OrganizationID: first.OrganizationID, UserID: fixture.Member,
		OrganizationVersion: read.Organization.Version, MemberVersion: read.Membership.Version}
	remove := func() outcome {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationMemberRemove(t, ctx, removeRequest)
		if err != nil || response == nil {
			t.Fatal("native organization member removal did not return a response")
		}
		var result outcome
		if readReferenceConsumerJSON(response, &result) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 ||
			!result.Committed || result.CommitOutcome != "committed" || result.OrganizationID != first.OrganizationID || result.MemberID != fixture.Member ||
			result.BeforeVersion != removeRequest.OrganizationVersion || result.AfterVersion != removeRequest.OrganizationVersion+1 ||
			result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.ActorID != fixture.Owner ||
			result.Recovery.UserID != fixture.Member || result.Recovery.TenantID != fixture.Tenant {
			t.Fatal("native organization member removal did not return the original committed membership outcome")
		}
		if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || result.CommandID == added.CommandID {
			t.Fatal("member removal did not return a distinct native command")
		}
		return result
	}
	removed, repeatedRemoval := remove(), remove()
	if removed.CommandID != repeatedRemoval.CommandID || removed.BeforeVersion != repeatedRemoval.BeforeVersion || removed.AfterVersion != repeatedRemoval.AfterVersion || *removed.Recovery != *repeatedRemoval.Recovery {
		t.Fatal("natural member removal retry did not recover its original receipt")
	}
	denied, err := http.NewRequestWithContext(ctx, http.MethodGet, get.URL.String(), nil)
	if err != nil {
		t.Fatal("cannot construct the removed member's ordinary organization read")
	}
	denied.Header.Set("Authorization", "Bearer "+fixture.OutsiderBearer)
	response, err = client.Do(denied)
	if err != nil {
		t.Fatal("removed member's ordinary organization read failed")
	}
	var refused struct {
		Error        string          `json:"error"`
		Organization json.RawMessage `json:"organization"`
		Membership   json.RawMessage `json:"membership"`
	}
	if readReferenceConsumerJSON(response, &refused) != nil || response.StatusCode != http.StatusForbidden || refused.Error != "forbidden" || len(refused.Organization) != 0 || len(refused.Membership) != 0 {
		t.Fatal("the removed member's original session retained organization read access")
	}
	t.Log("identitytest organization create and membership verified")
}
