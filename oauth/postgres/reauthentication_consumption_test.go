package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// These tests isolate the private record comparison and transaction seam. The
// PostgreSQL integration tests prove the SQL locks, rollback and constraints;
// synthetic signing here does not prove producer or current-owner admission.
func TestOAuthReauthenticationConsumptionRequiresExactOriginal(t *testing.T) {
	record, binding, now := oauthConsumptionFixture(t)
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name   string
		change func(*auth.SignedReauthenticationRecord, *identity.CommandBinding, *oauthConsumptionTestWork)
	}{
		{"matching", func(*auth.SignedReauthenticationRecord, *identity.CommandBinding, *oauthConsumptionTestWork) {}},
		{"different canonical record", func(r *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			r.CredentialVersion++
		}},
		{"different tenant", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			b.TenantID = "other-tenant"
		}},
		{"different user", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			b.UserID = "other-user"
		}},
		{"different action", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			b.OperationID = "identity.password.change"
		}},
		{"same issuing command", func(r *auth.SignedReauthenticationRecord, b *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			b.CommandID = identity.CommandID(r.Proof.Proof.ID)
		}},
		{"invalid consuming command", func(_ *auth.SignedReauthenticationRecord, b *identity.CommandBinding, _ *oauthConsumptionTestWork) {
			b.CommandID = "AAAAAAAAAAAAAAAAAAAAAA"
		}},
		{"missing original", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.present = false
		}},
		{"historical record without RP origin", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.origin = nil
		}},
		{"noncanonical RP origin", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			origin := "BAQEBAQEBAQEBAQEBAQEBR"
			w.origin = &origin
		}},
		{"zero RP origin", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			origin := "AAAAAAAAAAAAAAAAAAAAAA"
			w.origin = &origin
		}},
		{"already consumed", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.unused = false
		}},
		{"issued beyond the maximum stamp lead", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.now = now.Add(-identity.MaximumStampLead - time.Microsecond)
		}},
		{"expires while acquiring lock", func(r *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.afterLock = r.Proof.Proof.ExpiresAt
		}},
		{"action age expires before signed proof", func(_ *auth.SignedReauthenticationRecord, _ *identity.CommandBinding, w *oauthConsumptionTestWork) {
			w.afterLock = now.Add(30 * time.Second)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			candidate, command := record, binding
			work := &oauthConsumptionTestWork{wire: wire, present: true, unused: true, now: now, origin: oauthConsumptionOrigin()}
			scenario.change(&candidate, &command, work)
			err := consumeOAuthReauthenticationRecord(context.Background(), work, "oauth_rp", command, candidate, 30*time.Second)
			if scenario.name == "matching" {
				if err != nil || !work.marked {
					t.Fatal("exact fresh original not marked in caller transaction", err)
				}
				if !bytes.Equal(work.command, bytes.Repeat([]byte{2}, 16)) || work.purpose != "identity.password.set" || !work.consumedAt.Equal(now) || work.markedOrigin != *oauthConsumptionOrigin() {
					t.Fatal("consumption did not retain the new exact command and database time")
				}
				return
			}
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) || work.marked {
				t.Fatal("mismatched or unavailable original changed consumption", err)
			}
		})
	}
}

func TestOAuthReauthenticationLockedReadReturnsOnlyRetainedCanonicalOrigin(t *testing.T) {
	record, binding, now := oauthConsumptionFixture(t)
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	work := &oauthConsumptionTestWork{wire: wire, present: true, unused: true, now: now, origin: oauthConsumptionOrigin()}
	origin, checkedAt, err := lockOAuthReauthenticationRecord(context.Background(), work, "oauth_rp", binding, record, time.Minute)
	if err != nil || origin != *oauthConsumptionOrigin() || !checkedAt.Equal(now) || work.marked {
		t.Fatal("locked original pointer was changed or the read consumed proof", err)
	}
}

func TestOAuthReauthenticationConsumptionPreservesTransactionFailures(t *testing.T) {
	record, binding, now := oauthConsumptionFixture(t)
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("transaction observation unavailable")
	for _, stage := range []string{"lock", "database time", "write"} {
		t.Run(stage, func(t *testing.T) {
			work := &oauthConsumptionTestWork{wire: wire, present: true, unused: true, now: now, origin: oauthConsumptionOrigin(), failure: failure, failureStage: stage}
			if err := consumeOAuthReauthenticationRecord(context.Background(), work, "oauth_rp", binding, record, time.Minute); !errors.Is(err, failure) || work.marked {
				t.Fatal("transaction failure was masked or consumption generated", err)
			}
		})
	}
}

func oauthConsumptionFixture(t *testing.T) (auth.SignedReauthenticationRecord, identity.CommandBinding, time.Time) {
	t.Helper()
	key, err := NewReauthenticationSigningKey("consumption-evidence", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 123456000, time.UTC)
	record, err := key.sign(auth.SignedReauthenticationRecord{Issuer: "identity.example", Environment: "test", ProofVersion: 1,
		CredentialID: "provider-credential", CredentialVersion: 7,
		Proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Tenant: "tenant-a", Subject: "original-user", Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.set", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, SessionID: "original-session", SessionVersion: 3, Action: "identity.password.set"}})
	if err != nil {
		t.Fatal(err)
	}
	return record, identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-a", UserID: "original-user", OperationID: "identity.password.set"}, now
}

type oauthConsumptionTestWork struct {
	wire         []byte
	present      bool
	unused       bool
	now          time.Time
	afterLock    time.Time
	failure      error
	failureStage string
	marked       bool
	command      []byte
	purpose      string
	consumedAt   time.Time
	origin       *string
	markedOrigin string
}

func (w *oauthConsumptionTestWork) Query(context.Context, string, ...any) (oauthReauthenticationConsumptionRows, error) {
	if w.failureStage == "lock" {
		return nil, w.failure
	}
	if !w.afterLock.IsZero() {
		w.now = w.afterLock
	}
	return &oauthConsumptionTestRows{wire: bytes.Clone(w.wire), present: w.present, unused: w.unused, origin: w.origin}, nil
}

func (w *oauthConsumptionTestWork) DatabaseTime(context.Context) (time.Time, error) {
	if w.failureStage == "database time" {
		return time.Time{}, w.failure
	}
	return w.now, nil
}

func (w *oauthConsumptionTestWork) Exec(_ context.Context, _ string, args ...any) (int64, error) {
	if w.failureStage == "write" {
		return 0, w.failure
	}
	w.marked = true
	w.command, w.purpose, w.consumedAt = bytes.Clone(args[3].([]byte)), args[4].(string), args[5].(time.Time)
	w.markedOrigin = args[7].(string)
	return 1, nil
}

type oauthConsumptionTestRows struct {
	wire    []byte
	present bool
	unused  bool
	read    bool
	origin  *string
}

func (r *oauthConsumptionTestRows) Next() bool {
	if r.read || !r.present {
		return false
	}
	r.read = true
	return true
}
func (r *oauthConsumptionTestRows) Scan(dest ...any) error {
	*dest[0].(*[]byte), *dest[1].(*bool) = r.wire, r.unused
	*dest[2].(**string) = r.origin
	return nil
}
func (*oauthConsumptionTestRows) Err() error { return nil }
func (*oauthConsumptionTestRows) Close()     {}

func oauthConsumptionOrigin() *string {
	origin := "BAQEBAQEBAQEBAQEBAQEBA"
	return &origin
}
