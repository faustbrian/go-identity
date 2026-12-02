package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

type targetReader func(context.Context, session.TransferredSessionLookup) (session.TransferredSessionObservation, error)

func (r targetReader) ObserveTransferredSession(ctx context.Context, lookup session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
	return r(ctx, lookup)
}

func TestTransferredSessionReadRetainsEarliestPrimaryEvidenceAndExactOrigin(t *testing.T) {
	service, request, clock, source, config, _ := validationFixture(t)
	target, err := session.NewSessionTransferTarget("https://target.example", config.Audience, session.TransferResponseOnly)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.DigestForTransfer(config.LookupKeys[0], string(request.TenantID), target)
	if err != nil {
		t.Fatal(err)
	}
	child, err := session.PlanTransferredSession(source.Session, session.TransferredSessionPlan{
		Target: target, SessionID: "session-child", AuthorityScopeKey: "session:tenant-a:session-child", Lookup: digest,
	}, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	childSpec, _ := child.Bindings()
	initial := clock.now
	source.ReadStartedAt, source.ValidUntil = initial.Add(-time.Second), initial.Add(19*time.Second)
	childRead := session.SessionObservation{
		Active: true, Session: child, Current: childSpec.Authority, ReadStartedAt: initial, ValidUntil: initial.Add(20 * time.Second),
	}
	expectReads, calls := false, 0
	query, err := session.NewTransferredSessionService(service, target, targetReader(func(ctx context.Context, lookup session.TransferredSessionLookup) (session.TransferredSessionObservation, error) {
		calls++
		deadline, hasDeadline := ctx.Deadline()
		if !expectReads || lookup.TenantID != request.TenantID || len(lookup.Digests) != 1 || lookup.Digests[0] != digest || lookup.Target != target || !hasDeadline || deadline.IsZero() {
			t.Fatal("target read reached primary without its exact bounded lookup")
		}
		return session.TransferredSessionObservation{Source: *source, Child: childRead}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	request.Credential, err = session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := query.Get(t.Context(), request, "https://different.example"); err != nil || r.Authenticated() || calls != 0 {
		t.Fatal("foreign origin reached the primary or gained admission", err)
	}
	if r, err := service.Get(t.Context(), request); err != nil || r.Authenticated {
		t.Fatal("transfer credential authenticated through ordinary session lookup", err)
	}
	expectReads = true
	accepted, err := query.Get(t.Context(), request, "https://target.example")
	wantUntil := source.ValidUntil.Add(-config.ClockUncertainty)
	if err != nil || !accepted.Authenticated() || accepted.Record() != child || !accepted.ValidUntil().Equal(wantUntil) || calls != 1 {
		t.Fatal("exact child was not admitted with the earliest original evidence", err)
	}
	if err := accepted.ValidateAt("https://different.example", clock.now); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("copied target custody crossed origins", err)
	}
	if err := accepted.ValidateAt("https://target.example", wantUntil); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("target custody renewed the source's original acceptance window", err)
	}
	source.Active = false
	if r, err := query.Get(t.Context(), request, "https://target.example"); err != nil || r.Authenticated() {
		t.Fatal("child was admitted after source loss", err)
	}
	source.Active = true
	current, _ := source.Current.Bindings()
	current.Credential.Version++
	source.Current, err = session.NewAuthoritySnapshot(current)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := query.Get(t.Context(), request, "https://target.example"); err != nil || r.Authenticated() {
		t.Fatal("child was admitted after source authority changed", err)
	}
}
