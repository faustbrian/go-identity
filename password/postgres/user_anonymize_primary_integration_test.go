//go:build integration

package passwordpostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The primary fixture calls this after genuine native password/cookie/CSRF
// issuance, before advancing its target. It creates no alternate proof source.
func testUserAnonymizePrimaryAdmission(t *testing.T, ctx context.Context, source *ReauthenticationService, config UserAnonymizePrimaryConfig, original identity.Command, request UserAnonymizePrimaryRequest) UserAnonymizePrimaryAdmission {
	t.Helper()
	primary, err := NewUserAnonymizePrimarySource(source, config)
	if err != nil {
		t.Fatal("compose original administrative password admission", err)
	}
	admission, err := primary.Prepare(ctx, original, request)
	if err != nil || admission.primary.custody == nil {
		t.Fatal("genuine original administrative proof did not prepare", err)
	}
	digest, err := admission.CustodyDigest()
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("genuine original administrative proof did not retain its custody digest", err)
	}
	session, err := admission.Original()
	if err != nil {
		t.Fatal("retain original administrator session", err)
	}
	bindings, err := session.Bindings()
	spec, ok := original.UserAnonymize()
	if err != nil || !ok || bindings.UserID != identity.UserID(spec.Binding.ActorID) || bindings.TenantID != spec.Binding.TenantID {
		t.Fatal("prepared custody changed its original actor or tenant", err)
	}
	deadline, err := admission.Deadline()
	if err != nil || !deadline.After(source.c.Verifier.Now()) || deadline.After(request.Proof.Proof.ExpiresAt) ||
		deadline.After(request.Proof.Proof.IssuedAt.Add(config.MaximumAge)) {
		t.Fatal("prepared custody renewed its original proof deadline", err)
	}
	remember, err := bindings.Remember.Bindings()
	if err != nil {
		t.Fatal("read original session lifetime policy", err)
	}
	wantDeadline := request.Proof.Proof.ExpiresAt
	for _, bound := range []time.Time{request.Proof.Proof.IssuedAt.Add(config.MaximumAge), bindings.IssuedAt.Add(remember.AbsoluteTTL), bindings.LastActivityAt.Add(remember.IdleTTL)} {
		if bound.Before(wantDeadline) {
			wantDeadline = bound
		}
	}
	if !deadline.Equal(wantDeadline) || admission.primary.custody().checkTime(deadline.Add(time.Nanosecond)) == nil {
		t.Fatal("custody did not retain the earliest original proof/session limit")
	}
	repeated, err := primary.Prepare(ctx, original, request)
	if err != nil {
		t.Fatal("read-only admission consumed its original proof", err)
	}
	repeatedDeadline, err := repeated.Deadline()
	if err != nil || !repeatedDeadline.Equal(deadline) {
		t.Fatal("repeated preparation renewed freshness", err)
	}
	repeatedDigest, err := repeated.CustodyDigest()
	if err != nil || repeatedDigest != digest {
		t.Fatal("repeated preparation changed the exact original signed-record digest", err)
	}
	for name, change := range map[string]func(*UserAnonymizePrimaryRequest){
		"wrong proof session":  func(r *UserAnonymizePrimaryRequest) { r.Proof.SessionVersion++ },
		"missing synchronizer": func(r *UserAnonymizePrimaryRequest) { r.CSRFToken = UserAnonymizePrimaryRequest{}.CSRFToken },
		"wrong caller tenant":  func(r *UserAnonymizePrimaryRequest) { r.Caller.Request.Tenant = "another-tenant" },
		"wrong caller actor":   func(r *UserAnonymizePrimaryRequest) { r.Caller.Request.Subject.ID = "another-administrator" },
		"wrong caller target":  func(r *UserAnonymizePrimaryRequest) { r.Caller.Request.Resource.ID = "another-target" },
		"wrong caller action":  func(r *UserAnonymizePrimaryRequest) { r.Caller.Request.Action = "identity.user.suspend" },
		"stale caller policy":  func(r *UserAnonymizePrimaryRequest) { r.Caller.PolicyRevision++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := request
			changed.Caller = request.Caller.Clone()
			change(&changed)
			if denied, err := primary.Prepare(ctx, original, changed); err == nil || denied.primary.custody != nil {
				t.Fatal("different original authentication custody admitted")
			}
		})
	}
	changed := spec
	changed.ExpectedPrivacyEpoch++
	if denied, err := primary.Prepare(ctx, anonymizeVerificationCommand(t, changed), request); err == nil || denied.primary.custody != nil {
		t.Fatal("proof admitted another typed target intent")
	}
	for _, age := range []time.Duration{0, -time.Nanosecond, 15*time.Minute + time.Nanosecond} {
		changed := config
		changed.MaximumAge = age
		if constructed, err := NewUserAnonymizePrimarySource(source, changed); err == nil || constructed != nil {
			t.Fatal("unbounded original-proof age admitted")
		}
	}
	return admission
}
