//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresSessionFreshness(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionFreshness: true})
}

func proveReferenceSessionFreshness(t *testing.T, ctx context.Context, features reference.FeatureSet, cookies []*http.Cookie) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil || len(cookies) != 1 {
		t.Fatal("freshness needs original native password session", err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	policy, err := session.NewFreshnessPolicy(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := owner.RequireFresh(ctx, request, policy)
	if err != nil || !fresh.Authenticated {
		t.Fatal("genuine PostgreSQL password authentication not fresh", err)
	}
	original, err := fresh.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// A one-nanosecond policy denies the same genuinely authenticated session
	// without editing authentication metadata or sleeping across a test deadline.
	strict, err := session.NewFreshnessPolicy(time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := owner.RequireFresh(ctx, request, strict)
	if !errors.Is(err, session.ErrFreshnessRequired) || denied.Authenticated || denied.Session != (session.Session{}) {
		t.Fatal("stale sensitive-operation authentication admitted", err)
	}
	ordinary, err := owner.Get(ctx, request)
	if err != nil || !ordinary.Authenticated {
		t.Fatal("freshness denial revoked ordinary session", err)
	}
	retained, err := ordinary.Session.Bindings()
	if err != nil || !reflect.DeepEqual(retained, original) {
		t.Fatal("freshness check changed original authentication or session", err)
	}
	request.TenantID = "other-tenant"
	if result, err := owner.RequireFresh(ctx, request, policy); err == nil || result.Authenticated {
		t.Fatal("freshness crossed configured tenant", err)
	}
}
