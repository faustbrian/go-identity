package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
)

// The unlink proof is stamped on database time truncated to the second and
// judged on the service clock, which may trail or lead it. Within
// MaximumStampLead the unlink is admitted; beyond it the proof is refused.
func TestAccountUnlinkProofAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		database time.Duration
		admitted bool
	}{
		{"database 2s ahead", 2 * time.Second, true},
		{"database 100ms behind", -100 * time.Millisecond, true},
		{"database beyond the maximum lead", MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, r, _, p := unlinkCommandFixture(t)
			stamped := queryClock{}.Now().Add(tc.database)
			key := []byte("0123456789abcdef0123456789abcdef")
			signer, _ := capability.NewHMACSHA256Signer("unlink-key", key)
			verifier, _ := capability.NewHMACSHA256Verifier(key)
			keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example", ID: "unlink-key", Verifier: verifier}})
			// The issuing database clock signs and its consumer-configured
			// capability verifier admits the payload; this test isolates the
			// service's own proof judgement on its clock.
			caps, err := capability.NewService(capability.ServiceConfig{Issuer: "https://identity.example", Signer: signer, Resolver: keys, Clock: func() time.Time { return stamped }, Limits: capability.DefaultLimits()})
			if err != nil {
				t.Fatal(err)
			}
			p.IssuedAt, p.NotBefore, p.ExpiresAt = stamped, stamped, stamped.Add(time.Minute)
			if r.Proof, _, err = caps.Issue(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			s.caps = caps
			out, err := s.AccountUnlink(context.Background(), r)
			if tc.admitted && (err != nil || out.CommitOutcome != CommitOutcomeCommitted) {
				t.Fatal("unlink proof within the maximum stamp lead was refused", tc.database, out, err)
			}
			if !tc.admitted && !errors.As(err, new(ForbiddenError)) {
				t.Fatal("unlink proof beyond the maximum stamp lead was admitted", tc.database, err)
			}
		})
	}
}

func TestProofPayloadCurrentJudgesStampsAcrossClocks(t *testing.T) {
	now := queryClock{}.Now()
	for _, tc := range []struct {
		name     string
		payload  capability.Payload
		admitted bool
	}{
		{"stamps 2s ahead", capability.Payload{IssuedAt: now.Add(2 * time.Second), NotBefore: now.Add(2 * time.Second), ExpiresAt: now.Add(time.Minute)}, true},
		{"stamps behind", capability.Payload{IssuedAt: now.Add(-time.Second), NotBefore: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}, true},
		{"zero not-before", capability.Payload{IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, true},
		{"not-before beyond the lead", capability.Payload{IssuedAt: now, NotBefore: now.Add(MaximumStampLead + time.Nanosecond), ExpiresAt: now.Add(time.Minute)}, false},
		{"expired at now", capability.Payload{IssuedAt: now.Add(-time.Minute), ExpiresAt: now}, false},
		{"expired at the leading stamp", capability.Payload{IssuedAt: now.Add(2 * time.Second), ExpiresAt: now.Add(2 * time.Second)}, false},
		{"older than the maximum age", capability.Payload{IssuedAt: now.Add(-15 * time.Minute), ExpiresAt: now.Add(time.Second)}, false},
		{"lifetime above the maximum age", capability.Payload{IssuedAt: now, ExpiresAt: now.Add(15*time.Minute + time.Nanosecond)}, false},
	} {
		if got := proofPayloadCurrent(now, tc.payload, 15*time.Minute); got != tc.admitted {
			t.Fatal(tc.name, got)
		}
	}
}

// clockSkewCases are the database clock offsets from the service clock that
// every proof flow below runs: trailing, leading and beyond MaximumStampLead.
var clockSkewCases = []struct {
	name     string
	database time.Duration
	admitted bool
}{
	{"database 2s ahead", 2 * time.Second, true},
	{"database 100ms behind", -100 * time.Millisecond, true},
	{"database beyond the maximum lead", MaximumStampLead + time.Second, false},
}

// stampedCapabilities signs and verifies on the database clock that stamped
// the proof, so a test isolates the service's own judgement on its clock.
func stampedCapabilities(t *testing.T, id string, stamped time.Time) capability.Service {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	signer, _ := capability.NewHMACSHA256Signer(id, key)
	verifier, _ := capability.NewHMACSHA256Verifier(key)
	keys, _ := capability.NewKeySet([]capability.Key{{Issuer: "https://identity.example", ID: id, Verifier: verifier}})
	caps, err := capability.NewService(capability.ServiceConfig{Issuer: "https://identity.example", Signer: signer, Resolver: keys, Clock: func() time.Time { return stamped }, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	return caps
}

func TestAccountLinkProofAcrossClocks(t *testing.T) {
	for _, tc := range clockSkewCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, r, _, p := linkCommandFixture(t)
			stamped := queryClock{}.Now().Add(tc.database)
			caps := stampedCapabilities(t, "link-key", stamped)
			p.IssuedAt, p.NotBefore, p.ExpiresAt = stamped, stamped, stamped.Add(time.Minute)
			var err error
			if r.Proof, _, err = caps.Issue(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			s.caps = caps
			out, err := s.AccountLink(context.Background(), r)
			if tc.admitted && (err != nil || out.CommitOutcome != CommitOutcomeCommitted) {
				t.Fatal("link proof within the maximum stamp lead was refused", tc.database, err)
			}
			if !tc.admitted && !errors.As(err, new(ForbiddenError)) {
				t.Fatal("link proof beyond the maximum stamp lead was admitted", tc.database, err)
			}
		})
	}
}

func TestIdentifierProofAcrossClocks(t *testing.T) {
	for _, tc := range clockSkewCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, r, _ := identifierCommandFixture(t)
			// Identifier proofs carry whole seconds, as the database issuer
			// truncates them.
			stamped := queryClock{}.Now().Add(tc.database).Truncate(time.Second)
			caps := stampedCapabilities(t, "identifier-key", stamped)
			b := CommandBinding{CommandID: r.CommandID, TenantID: r.Change.TenantID, UserID: r.Change.UserID, ActorID: ActorID(r.ActorScope.Request.Subject.ID), ActorKind: r.ActorScope.Request.Subject.Kind, OperationID: identifierOperation(r.Change.Action), PolicyID: s.config.Query.PolicyID, PolicyVersion: s.config.Query.PolicyVersion, SchemaID: "identity-identifier", SchemaVersion: 1, CorrelationID: string(r.CommandID)}
			b.RecordID = string(r.Change.ID)
			p, err := BuildIdentifierProofPayload(IdentifierProofSpec{Command: IdentifierCommand{Binding: b, Change: r.Change, SessionID: r.SessionID, SessionVersion: r.SessionVersion}, Issuer: s.config.ProofIssuer, Audience: s.config.ProofAudience, ID: "identifier-proof-a", IssuedAt: stamped, ExpiresAt: stamped.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			if r.Proof, _, err = caps.Issue(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			s.caps = caps
			out, err := s.IdentifierChange(context.Background(), r)
			if tc.admitted && (err != nil || out.CommitOutcome != CommitOutcomeCommitted) {
				t.Fatal("identifier proof within the maximum stamp lead was refused", tc.database, err)
			}
			if !tc.admitted && !errors.As(err, new(ForbiddenError)) {
				t.Fatal("identifier proof beyond the maximum stamp lead was admitted", tc.database, err)
			}
		})
	}
}

// The unlink proof's issue time is its database reading truncated to the
// second, so a parent leading that reading by up to MaximumStampLead may lead
// the truncated stamp by up to a second more.
func TestUnlinkProofFollowsParentAcrossTruncation(t *testing.T) {
	issued := queryClock{}.Now().Truncate(time.Second)
	reading := issued.Add(900 * time.Millisecond)
	if !unlinkProofFollowsParent(issued, reading.Add(4500*time.Millisecond)) {
		t.Fatal("parent 4.5s ahead of the untruncated reading refused")
	}
	if unlinkProofFollowsParent(issued, issued.Add(time.Second+MaximumStampLead+time.Nanosecond)) {
		t.Fatal("parent beyond the lead after truncation admitted")
	}
}
