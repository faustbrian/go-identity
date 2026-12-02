package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestTransferDigestIsDisjointFromOrdinarySessionAndAlternativeTargets(t *testing.T) {
	key, err := session.NewDigestKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	target := func(origin, audience string, mode session.SessionTransferDelivery) session.SessionTransferTarget {
		t.Helper()
		value, err := session.NewSessionTransferTarget(origin, audience, mode)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	selected := target("https://target.example", "identity", session.TransferResponseOnly)
	ordinary, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	got, err := token.DigestForTransfer(key, "tenant-a", selected)
	if err != nil || ordinary == got || got.KeyVersion != 2 || got.Sum == ([32]byte{}) {
		t.Fatal("transfer lookup was not exact and separate from ordinary lookup", err)
	}
	for _, other := range []struct {
		tenant string
		target session.SessionTransferTarget
	}{
		{"tenant-b", selected},
		{"tenant-a", target("https://other.example", "identity", session.TransferResponseOnly)},
		{"tenant-a", target("https://target.example", "other-service", session.TransferResponseOnly)},
		{"tenant-a", target("https://target.example", "identity", session.TransferTargetCookie)},
	} {
		value, err := token.DigestForTransfer(key, other.tenant, other.target)
		if err != nil || value == got {
			t.Fatal("alternative transfer configuration uses the original lookup", err)
		}
	}
	if again, err := token.DigestForTransfer(key, "tenant-a", selected); err != nil || again != got {
		t.Fatal("the same target cannot locate its original digest", err)
	}
	for _, origin := range []string{"http://localhost", "https://target.example/", "https://target.example?", "https://target.example#", "https://user@target.example"} {
		if got, err := session.NewSessionTransferTarget(origin, "identity", session.TransferResponseOnly); err == nil || got != (session.SessionTransferTarget{}) {
			t.Fatal("non-origin input was accepted")
		}
	}
}

func TestPrepareTransferSourceKeepsOriginalAuthorityAndCapsProofAtFreshness(t *testing.T) {
	service, request, clock, observed, config, reader := validationFixture(t)
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	target, err := session.NewSessionTransferTarget("https://target.example", spec.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	clock.now = spec.Authentication.Proof.IssuedAt.Add(14*time.Minute + 30*time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	get, err := service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal("source fixture not admitted", err)
	}
	source, err := service.PrepareTransferSource(get, target)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := source.Bindings()
	if err != nil || plan.Session != get.Session || plan.Target != target || !plan.IssuedAt.Equal(clock.now.Truncate(time.Second)) || !plan.ExpiresAt.Equal(spec.Authentication.Proof.IssuedAt.Add(15*time.Minute).Truncate(time.Second)) {
		t.Fatal("proof exceeded original authentication freshness or changed source custody", err)
	}
	if err := source.ValidateAt(get.ValidUntil().Add(-time.Nanosecond)); err != nil {
		t.Fatal("original valid window was shortened unexpectedly", err)
	}
	if err := source.ValidateAt(get.ValidUntil()); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("transfer source renewed the original authority read", err)
	}
	foreign, err := session.NewSessionService(reader, config)
	if err != nil {
		t.Fatal(err)
	}
	wrongAudience, _ := session.NewSessionTransferTarget("https://target.example", "another-audience", session.TransferResponseOnly)
	cookie, _ := session.NewSessionTransferTarget("https://target.example", spec.Audience, session.TransferTargetCookie)
	for _, test := range []struct {
		svc    *session.SessionService
		get    session.GetResult
		target session.SessionTransferTarget
	}{
		{service, session.GetResult{Authenticated: true, Session: get.Session}, target},
		{foreign, get, target}, {service, get, wrongAudience}, {service, get, cookie},
	} {
		if out, err := test.svc.PrepareTransferSource(test.get, test.target); !errors.Is(err, session.ErrUnauthenticated) || out != (session.SessionTransferSource{}) {
			t.Fatal("wrong source, target or transport produced transfer preparation", err)
		}
	}
	clock.now = spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	get, err = service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal("base session should still be independently usable", err)
	}
	if _, err := service.PrepareTransferSource(get, target); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("last instant of original authentication freshness was not exclusive", err)
	}
}
