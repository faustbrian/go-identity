package postgres

import (
	"crypto/sha256"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// clockLeadRecord returns a password/TOTP session record whose
// application-stamped proof IssuedAt and continuation deadline lead the
// database-stamped VerifiedAt by lead.
func clockLeadRecord(t *testing.T, lead time.Duration) (session.Session, error) {
	t.Helper()
	return clockLeadRecordMethod(t, "totp", lead)
}

// clockLeadRecordMethod is clockLeadRecord for a totp, recovery-code or
// security-key factor.
func clockLeadRecordMethod(t *testing.T, method string, lead time.Duration) (session.Session, error) {
	t.Helper()
	base := method
	if method == "security-key" {
		base = "totp"
	}
	_, record := mfaCompletionMappingMethod(t, true, true, base)
	s, err := record.Bindings()
	if err != nil {
		return session.Session{}, err
	}
	m, err := record.MFAAuthentication().Bindings()
	if err != nil {
		return session.Session{}, err
	}
	if method == "security-key" {
		m.Method = method
	}
	s.Authentication.Proof.IssuedAt = m.VerifiedAt.Add(lead)
	s.Authentication.Proof.ExpiresAt = m.VerifiedAt.Add(10 * time.Minute)
	m.ValidUntil = m.VerifiedAt.Add(5*time.Minute + lead)
	metadata, err := session.NewMFAAuthentication(m)
	if err != nil {
		return session.Session{}, err
	}
	return session.NewSessionWithPasswordMFAAndCSRF(s, metadata, record.CSRFState())
}

// A password/TOTP record whose application-stamped proof leads its
// database-stamped LastActivityAt is stored, read back and mapped by judging
// it at Session.LifetimeAcross(LastActivityAt); beyond the lead the Go owner
// refuses it.
func TestStoredMFARecordLifetimeJudgesTheProofAcrossClocks(t *testing.T) {
	for _, lead := range []time.Duration{100 * time.Millisecond, 2 * time.Second, identity.MaximumStampLead} {
		record, err := clockLeadRecord(t, lead)
		if err != nil {
			t.Fatal("record within the lead refused", lead, err)
		}
		spec, _ := record.Bindings()
		wire, expiry, err := encodeRecord(record)
		if err != nil {
			t.Fatal("storage refused a record within the lead", lead, err)
		}
		row := primaryStoredRow{payload: wire, state: "active", familyState: "active", familyCurrent: "1", expiry: expiry, storedTenant: string(spec.TenantID), storedID: spec.SessionID, user: string(spec.UserID), family: spec.FamilyID, version: "1", familyVersion: "1", digestVersion: int64(spec.Lookup.KeyVersion), storedDigest: spec.Lookup.Sum[:]}
		row.version, row.familyVersion = uintText(spec.Version), uintText(spec.FamilyVersion)
		row.familyCurrent = row.familyVersion
		if _, err := row.decode(spec.TenantID, spec.SessionID, nil); err != nil {
			t.Fatal("stored read refused a record within the lead", lead, err)
		}
		if _, err := OIDCEndSessionFields(record, spec.LastActivityAt.Add(time.Second).UTC().Truncate(time.Microsecond)); err != nil {
			t.Fatal("end-session mapping refused a record within the lead", lead, err)
		}
	}
	if _, err := clockLeadRecord(t, identity.MaximumStampLead+time.Millisecond); err == nil {
		t.Fatal("record beyond the lead admitted")
	}
}

func uintText(v uint64) string { return strconv.FormatUint(v, 10) }

// Replay evidence judges a retired MFA record whose primary proof leads its
// database-stamped activity at Session.LifetimeAcross(LastActivityAt).
func TestReplayEvidenceJudgesMFARecordsAcrossClocks(t *testing.T) {
	record, err := clockLeadRecord(t, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := record.Bindings()
	wire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(wire)
	life, err := record.LifetimeAcross(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	before := uintText(spec.Version)
	row := retainedReplayRow{record: wire, hash: sum[:], command: make([]byte, 16), user: string(spec.UserID), id: spec.SessionID, family: spec.FamilyID, before: before,
		expires: life.AbsoluteExpiresAt.UTC().Format(storedTimeLayout), rotationUser: string(spec.UserID), rotationID: spec.SessionID, rotationFamily: spec.FamilyID, rotationBefore: before, retired: true}
	row.command[15] = 1
	if _, err := row.intactEvidence(spec.TenantID, spec.Lookup); err != nil {
		t.Fatal("replay evidence refused a record within the lead", err)
	}
}
