package passwordpostgres

import (
	"encoding/hex"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func privacyExportReauthenticationFixture() (identity.PrivacyExportRequestCommand, auth.SignedReauthenticationRecord, time.Time) {
	id := "AQEBAQEBAQEBAQEBAQEBAQ"
	now := time.Date(2026, 12, 3, 10, 0, 0, 750000000, time.UTC)
	intent := identity.PrivacyExportRequestCommand{
		Binding: identity.CommandBinding{
			CommandID: identity.CommandID(id), TenantID: identity.TenantID(id), UserID: identity.UserID(id),
			ActorID: identity.ActorID(id), ActorKind: authorization.SubjectUser,
			OperationID: "identity.privacy-export.request", PolicyID: "privacy-policy", PolicyVersion: 1,
			SchemaID: "identity-privacy-export", SchemaVersion: 1, CorrelationID: id,
		},
		ExpectedIdentityVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 5,
		SessionID: "fresh-session", SessionVersion: 2, MaximumBytes: 256 << 20, ArtifactTTL: 24 * time.Hour,
	}
	for _, contributor := range identity.PrivacyExportContributorsV1() {
		intent.Projections = append(intent.Projections, identity.PrivacyExportProjectionSpecV1{
			ContributorID: contributor, ProjectionID: identity.PrivacyExportSubjectJournalV1,
		})
	}
	record := auth.SignedReauthenticationRecord{
		Issuer: "https://identity.example", Environment: "test", ProofVersion: 1,
		CredentialID: "password", CredentialVersion: 3, KeyID: "reauthentication-evidence",
		Proof: auth.ReauthenticationProof{
			Proof: auth.Proof{
				ID: "AgICAgICAgICAgICAgICAg", Tenant: id, Subject: id,
				Method: "password", Assurance: auth.AssuranceSingleFactor,
				Purpose: "identity.privacy-export.request", Audience: "identity-backend",
				IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute),
			},
			SessionID: intent.SessionID, SessionVersion: intent.SessionVersion,
			Action: "identity.privacy-export.request",
		},
	}
	return intent, record, now
}

func TestPrivacyExportReauthenticationPayloadBindsExactIntentAndExclusiveLifetime(t *testing.T) {
	for _, tc := range []struct {
		name           string
		recordLifetime time.Duration
		childLifetime  time.Duration
	}{
		{name: "five minute maximum", recordLifetime: 10 * time.Minute, childLifetime: 5 * time.Minute},
		{name: "parent expiry rounded down", recordLifetime: 2*time.Minute + 900*time.Millisecond, childLifetime: 2*time.Minute + time.Second},
		{name: "last current whole second", recordLifetime: 250 * time.Millisecond, childLifetime: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent, record, now := privacyExportReauthenticationFixture()
			record.Proof.Proof.ExpiresAt = now.Add(tc.recordLifetime)
			const provisionalID = "AwMDAwMDAwMDAwMDAwMDAw"
			got, err := buildPrivacyExportReauthenticationPayload(intent, record, "identity-backend", provisionalID, now)
			if err != nil {
				t.Fatal("trusted current password evidence did not produce the child payload", err)
			}
			issuedAt := now.UTC().Truncate(time.Second)
			want, err := identity.BuildPrivacyExportProofPayload(identity.PrivacyExportProofSpec{
				Command: intent, Issuer: record.Issuer, Audience: "identity-backend", ID: provisionalID,
				IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(tc.childLifetime),
			})
			if err != nil {
				t.Fatal("canonical root payload fixture is invalid", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatal("child payload differs from the canonical exact-intent root profile")
			}
			digest, err := identity.PrivacyExportIntentDigest(intent)
			if err != nil {
				t.Fatal(err)
			}
			if got.Subject != string(intent.Binding.UserID) || got.Tenant != string(intent.Binding.TenantID) || got.Resource != string(intent.Binding.UserID) || got.Bearer || got.MaxUses != 1 || got.Operation != "identity.privacy-export.request" || len(got.Caveats) != 1 || got.Caveats["intent_digest"] != hex.EncodeToString(digest[:]) {
				t.Fatal("child is not subject-bound, one-use and bound to the exact canonical intent")
			}
			if !got.ExpiresAt.After(now) || got.ExpiresAt.After(record.Proof.Proof.ExpiresAt) || got.IssuedAt.Nanosecond() != 0 || got.ExpiresAt.Nanosecond() != 0 || !got.NotBefore.Equal(got.IssuedAt) {
				t.Fatal("child lifetime escapes the current exclusive parent interval")
			}
		})
	}
}

func TestPrivacyExportReauthenticationPayloadRejectsForeignScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*identity.PrivacyExportRequestCommand, *auth.SignedReauthenticationRecord)
	}{
		{name: "other tenant", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Tenant = "other-tenant"
		}},
		{name: "other user", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Subject = "other-user"
		}},
		{name: "other session", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.SessionID = "other-session"
		}},
		{name: "other session version", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.SessionVersion++
		}},
		{name: "other purpose", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Purpose = "identity.password.change"
		}},
		{name: "other action", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Action = "identity.password.change"
		}},
		{name: "other audience", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Audience = "other-backend"
		}},
		{name: "other method", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Method = "oauth"
		}},
		{name: "missing assurance", change: func(_ *identity.PrivacyExportRequestCommand, r *auth.SignedReauthenticationRecord) {
			r.Proof.Proof.Assurance = 0
		}},
		{name: "other actor", change: func(c *identity.PrivacyExportRequestCommand, _ *auth.SignedReauthenticationRecord) {
			c.Binding.ActorID = "AgICAgICAgICAgICAgICAg"
		}},
		{name: "service actor", change: func(c *identity.PrivacyExportRequestCommand, _ *auth.SignedReauthenticationRecord) {
			c.Binding.ActorKind = authorization.SubjectServiceAccount
		}},
		{name: "invalid intent", change: func(c *identity.PrivacyExportRequestCommand, _ *auth.SignedReauthenticationRecord) {
			c.ExpectedAuthorityVersion = 0
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent, record, now := privacyExportReauthenticationFixture()
			tc.change(&intent, &record)
			got, err := buildPrivacyExportReauthenticationPayload(intent, record, "identity-backend", "AwMDAwMDAwMDAwMDAwMDAw", now)
			if err == nil || !reflect.DeepEqual(got, capability.Payload{}) {
				t.Fatal("foreign or invalid evidence returned a usable or partial child payload")
			}
		})
	}
}

func TestPrivacyExportReauthenticationPayloadRejectsNoncurrentIntervals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*auth.SignedReauthenticationRecord, *time.Time)
	}{
		{name: "zero current time", change: func(_ *auth.SignedReauthenticationRecord, now *time.Time) { *now = time.Time{} }},
		{name: "zero issued time", change: func(r *auth.SignedReauthenticationRecord, _ *time.Time) { r.Proof.Proof.IssuedAt = time.Time{} }},
		{name: "future issued time", change: func(r *auth.SignedReauthenticationRecord, now *time.Time) {
			r.Proof.Proof.IssuedAt = now.Add(time.Nanosecond)
		}},
		{name: "zero expiry", change: func(r *auth.SignedReauthenticationRecord, _ *time.Time) { r.Proof.Proof.ExpiresAt = time.Time{} }},
		{name: "expired", change: func(r *auth.SignedReauthenticationRecord, now *time.Time) {
			r.Proof.Proof.ExpiresAt = now.Add(-time.Nanosecond)
		}},
		{name: "exclusive expiry reached", change: func(r *auth.SignedReauthenticationRecord, now *time.Time) { r.Proof.Proof.ExpiresAt = *now }},
		{name: "positive parent interval rounds to empty child", change: func(r *auth.SignedReauthenticationRecord, now *time.Time) {
			r.Proof.Proof.ExpiresAt = now.Add(time.Nanosecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent, record, now := privacyExportReauthenticationFixture()
			tc.change(&record, &now)
			got, err := buildPrivacyExportReauthenticationPayload(intent, record, "identity-backend", "AwMDAwMDAwMDAwMDAwMDAw", now)
			if err == nil || !reflect.DeepEqual(got, capability.Payload{}) {
				t.Fatal("noncurrent or empty child interval returned a usable or partial payload")
			}
		})
	}
}
