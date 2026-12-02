package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestPlanTransferredSessionPreservesFamilyAndOriginalLifetime(t *testing.T) {
	input := sessionSpec(t)
	source, err := session.NewSession(input)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(2, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := session.NewSessionTransferTarget("https://target.example", input.Audience, session.TransferResponseOnly)
	digest, err := token.DigestForTransfer(key, string(input.TenantID), target)
	if err != nil {
		t.Fatal(err)
	}
	plan := session.TransferredSessionPlan{Target: target, SessionID: "session-child", AuthorityScopeKey: "session:tenant-a:session-child", Lookup: digest}
	now := input.LastActivityAt.Add(time.Minute)
	out, err := session.PlanTransferredSession(source, plan, now)
	if err != nil {
		t.Fatal(err)
	}
	child, err := out.Bindings()
	if err != nil || child.SessionID != plan.SessionID || child.Lookup != digest || child.Version != 1 || out.CSRFState() != (session.CSRFState{}) {
		t.Fatal("transfer did not establish its own tokenless-synchronizer successor", err)
	}
	gotAuthority, _ := child.Authority.Bindings()
	wantAuthority, _ := input.Authority.Bindings()
	wantAuthority.Session = session.AuthorityBinding{ScopeKey: plan.AuthorityScopeKey, Version: 1}
	if gotAuthority != wantAuthority {
		t.Fatal("child changed a non-child authority dimension")
	}
	child.SessionID, child.Lookup, child.Version, child.Authority = input.SessionID, input.Lookup, input.Version, input.Authority
	if child != input {
		t.Fatal("child changed authentication, owner, family, original timestamps or remember policy")
	}
	before, _ := source.Lifetime(now)
	after, err := out.Lifetime(now)
	if err != nil || !before.ExpiresAt.Equal(after.ExpiresAt) || !before.AbsoluteExpiresAt.Equal(after.AbsoluteExpiresAt) || before.Fresh != after.Fresh {
		t.Fatal("transfer extended source lifetime or freshness", err)
	}
	if err := session.ValidateTransferredSession(source, out, target, now); err != nil {
		t.Fatal("exact native parent and child were not compatible", err)
	}
	bound, _ := out.Bindings()
	bound.LastActivityAt = bound.LastActivityAt.Add(time.Second)
	longerChild, err := session.NewSession(bound)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.ValidateTransferredSession(source, longerChild, target, now); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("primary projection accepted a child with extended idle lifetime", err)
	}
	bad := plan
	bad.SessionID = input.SessionID
	if _, err := session.PlanTransferredSession(source, bad, now); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("transfer overwrote the source session ID", err)
	}
	if _, err := session.PlanTransferredSession(source, plan, input.Authentication.Proof.IssuedAt.Add(15*time.Minute)); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("transfer succeeded at the original 15-minute freshness boundary", err)
	}
	if err := session.ValidateTransferredSession(source, out, target, input.Authentication.Proof.IssuedAt.Add(16*time.Minute)); err != nil {
		t.Fatal("reading an already-issued child incorrectly demanded another fresh authentication", err)
	}
	if err := session.ValidateTransferredSession(source, out, target, before.ExpiresAt); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("child remained structurally usable at the source's exclusive expiry", err)
	}
}
