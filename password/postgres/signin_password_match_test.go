package passwordpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

type signinCredentialReads func(int) (password.CredentialSnapshot, error)

// countingCredentialReads serves the nth read (from 1) through f.
type countingCredentialReads struct {
	n int
	f signinCredentialReads
}

func (c *countingCredentialReads) ReadPasswordCredential(context.Context, password.CredentialKey) (password.CredentialSnapshot, error) {
	c.n++
	return c.f(c.n)
}

func signinMatchFixture(t *testing.T) (password.VerifierConfig, func(enabled bool, authorityVersion uint64) password.CredentialSnapshot) {
	t.Helper()
	_, _, policy := storedFixture(t)
	crypto, err := primitive.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := crypto.Hash(t.Context(), []byte("synthetic-correct-password"))
	if err != nil {
		t.Fatal(err)
	}
	dummy, err := crypto.Hash(t.Context(), []byte("synthetic-dummy-only"))
	if err != nil {
		t.Fatal(err)
	}
	// PostgreSQL keeps microseconds; Linux clocks carry nanoseconds.
	now := time.Now().UTC().Truncate(time.Microsecond)
	snapshot := func(enabled bool, authorityVersion uint64) password.CredentialSnapshot {
		s, err := password.NewCredentialSnapshot(identity.CredentialAuthorityRecord{
			User:             identity.User{ID: "user-a", TenantID: "tenant-a", Status: identity.StatusActive, Version: 3},
			Credential:       identity.CredentialRef{ID: "password", TenantID: "tenant-a", UserID: "user-a", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 2},
			AuthorityVersion: authorityVersion, Enabled: enabled, ExpiresAt: now.Add(time.Hour),
		}, hash)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	return password.VerifierConfig{Primitive: crypto, MaximumBytes: 128, Timeout: 5 * time.Second, DummyHash: dummy, Now: time.Now}, snapshot
}

func signinMatchRequest(t *testing.T, subject identity.UserID, secret string) password.VerifyPasswordRequest {
	t.Helper()
	s, err := primitive.NewSecret([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Destroy)
	return password.VerifyPasswordRequest{TenantID: "tenant-a", SubjectID: subject, Password: s}
}

// The verifier re-reads the credential only after a matching comparison.
// Pin the read counts the match detection relies on.
func TestSigninPasswordMatchReadCounts(t *testing.T) {
	config, snapshot := signinMatchFixture(t)
	current := snapshot(true, 7)
	for _, c := range []struct {
		name    string
		subject identity.UserID
		secret  string
		stored  password.CredentialSnapshot
		reads   int
		matched bool
	}{
		{"match", "user-a", "synthetic-correct-password", current, 2, true},
		{"mismatch", "user-a", "synthetic-wrong-password", current, 1, false},
		{"ineligible", "user-a", "synthetic-correct-password", snapshot(false, 7), 1, false},
		{"unknown-subject", "", "synthetic-correct-password", current, 0, false},
	} {
		reader := &countingCredentialReads{f: func(int) (password.CredentialSnapshot, error) { return c.stored, nil }}
		comparison, observation, matched, err := verifySigninPassword(t.Context(), config, reader, signinMatchRequest(t, c.subject, c.secret))
		if err != nil || reader.n != c.reads || observation.reads != c.reads || matched != c.matched || comparison.Matched != c.matched {
			t.Fatal("read count or match changed", c.name, reader.n, matched, err)
		}
	}
}

// A failure on or after the post-match re-read is a post-credential failure:
// it becomes the exact wrong-password result with one "unavailable" signal.
// A failing first read with a wrong password keeps its error and no signal.
func TestSigninPasswordMatchConcealsPostMatchReadFailures(t *testing.T) {
	config, snapshot := signinMatchFixture(t)
	current := snapshot(true, 7)
	command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	rejected := password.SigninResult{State: auth.SignInStateRejected, Issuance: session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeNotCommitted}}
	for _, c := range []struct {
		name    string
		secret  string
		second  func() (password.CredentialSnapshot, error)
		first   error
		conceal bool
	}{
		{"second-read-fails", "synthetic-correct-password", func() (password.CredentialSnapshot, error) {
			return password.CredentialSnapshot{}, errors.New("primary unavailable")
		}, nil, true},
		{"second-read-stale", "synthetic-correct-password", func() (password.CredentialSnapshot, error) { return snapshot(true, 8), nil }, nil, true},
		{"first-read-fails-wrong-password", "synthetic-wrong-password", nil, errors.New("primary unavailable"), false},
	} {
		reader := &countingCredentialReads{f: func(n int) (password.CredentialSnapshot, error) {
			if n == 1 {
				if c.first != nil {
					return password.CredentialSnapshot{}, c.first
				}
				return current, nil
			}
			return c.second()
		}}
		_, _, matched, err := verifySigninPassword(t.Context(), config, reader, signinMatchRequest(t, "user-a", c.secret))
		if err == nil || matched != c.conceal {
			t.Fatal("post-match failure not classified", c.name, matched, err)
		}
		var classes []SigninFailureClass
		var commands []identity.CommandID
		s := &SigninService{c: SigninConfig{ConcealedFailure: func(class SigninFailureClass, id identity.CommandID) {
			classes, commands = append(classes, class), append(commands, id)
		}}}
		out, outErr := s.concealPostCredentialFailure(matched, rejected, rejected, err)
		if c.conceal {
			if outErr != nil || out.State != auth.SignInStateRejected || out.Issuance.CommitOutcome != identity.CommitOutcomeNotCommitted || len(classes) != 1 || classes[0] != SigninFailureUnavailable || commands[0] != command {
				t.Fatal("post-match failure was not the wrong-password result with one signal", c.name, outErr, classes)
			}
		} else if outErr == nil || len(classes) != 0 {
			t.Fatal("pre-match failure was concealed or signalled", c.name, outErr, classes)
		}
	}
}
