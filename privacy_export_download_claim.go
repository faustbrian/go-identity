package identity

import (
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-capability/v2"
)

const privacyExportDownloadOperation = "identity.privacy-export.download"

// PrivacyExportDownloadProofSpec is independently retained issuance metadata.
// The caller must supply the authenticated exact session and published manifest,
// including the original capability ID and window, never copy authority from a
// presented token. The typed manifest authenticates immutable metadata, not
// current publication, identity state, session eligibility or absence of hold.
// Treat the spec as sensitive and do not mutate it during either operation.
type PrivacyExportDownloadProofSpec struct {
	Manifest              PrivacyExportSealedManifestV1
	PublicationGeneration uint64
	SessionID             string
	SessionVersion        uint64
	Origin                string
	Issuer, Audience, ID  string
	IssuedAt, ExpiresAt   time.Time
}

// BuildPrivacyExportDownloadProofPayload returns owned unsigned metadata for
// exactly one download of the sealed export by the retained session. Its
// whole-second interval is at most five minutes and lies inside the artifact
// lifetime. The exact raw HTTPS origin is retained without normalization.
// No clock, signing, consumption, rotation, current-state checks or I/O occurs.
// Invalid input returns zero Payload and redacted InvalidInputError. The returned
// sensitive payload must not be logged and grants no download authority itself.
func BuildPrivacyExportDownloadProofPayload(s PrivacyExportDownloadProofSpec) (capability.Payload, error) {
	if !s.Manifest.Valid() || s.PublicationGeneration == 0 || !validDirectoryID(s.SessionID) || s.SessionVersion == 0 ||
		!validPrivacyDownloadOrigin(s.Origin) || !validClaimIssuer(s.Issuer) || len(s.Issuer) > 256 ||
		!validDirectoryID(s.Audience) || !validDirectoryID(s.ID) {
		return capability.Payload{}, InvalidInputError{Field: "privacy_export_download_proof_spec"}
	}
	if s.IssuedAt.IsZero() || s.ExpiresAt.IsZero() || s.IssuedAt.Unix() < 0 || s.ExpiresAt.UTC().Year() > 9999 ||
		s.IssuedAt.Nanosecond() != 0 || s.ExpiresAt.Nanosecond() != 0 || !s.ExpiresAt.After(s.IssuedAt) ||
		s.ExpiresAt.Sub(s.IssuedAt) > 5*time.Minute {
		return capability.Payload{}, InvalidInputError{Field: "privacy_export_download_proof_spec"}
	}
	r := s.Manifest.Record()
	if s.IssuedAt.Before(time.UnixMicro(r.CreatedAtMicroseconds)) || s.ExpiresAt.After(time.UnixMicro(r.ExpiresAtMicroseconds)) {
		return capability.Payload{}, InvalidInputError{Field: "privacy_export_download_proof_spec"}
	}
	return capability.Payload{
		Version: 1, Issuer: s.Issuer, Audiences: []string{s.Audience},
		Subject: string(r.SubjectID), Tenant: string(r.TenantID), Resource: string(r.ExportID),
		Operation: privacyExportDownloadOperation, ID: s.ID, MaxUses: 1,
		IssuedAt: s.IssuedAt.UTC(), NotBefore: s.IssuedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(),
		Caveats: map[string]string{
			"privacy_epoch":          strconv.FormatUint(r.PrivacyEpoch, 10),
			"snapshot_digest":        hex.EncodeToString(r.SnapshotDigest[:]),
			"manifest_digest":        hex.EncodeToString(r.Digest[:]),
			"archive_digest":         hex.EncodeToString(r.ArchiveDigest[:]),
			"artifact_expires_us":    strconv.FormatInt(r.ExpiresAtMicroseconds, 10),
			"publication_generation": strconv.FormatUint(s.PublicationGeneration, 10),
			"session_id":             s.SessionID, "session_version": strconv.FormatUint(s.SessionVersion, 10),
			"origin": s.Origin,
		},
	}, nil
}

// AuthorizePrivacyExportDownloadProof compares a verified Grant to the complete
// independently supplied original spec. Invalid specs return InvalidInputError;
// a missing or different grant returns redacted ForbiddenError. Success proves
// exact metadata only: it does not reverify signature/time, reserve or consume a
// use, verify the current session, publication, identity or hold, rotate a token,
// or perform I/O. The primary authority must still enforce those boundaries
// atomically before a download; this function never checks a clock.
func AuthorizePrivacyExportDownloadProof(s PrivacyExportDownloadProofSpec, grant capability.Grant) error {
	want, err := BuildPrivacyExportDownloadProofPayload(s)
	if err != nil {
		return err
	}
	got := grant.Payload()
	// Grant.Authorize ignores extra attempted-use caveats and does not check
	// use count, ID or time metadata; M37's exact issuance profile checks all of
	// them here, including missing and additional encoded caveats.
	if got.Version != want.Version || got.Bearer || got.MaxUses != 1 || got.ID != want.ID ||
		len(got.Audiences) != 1 || got.CorrelationID != "" || !maps.Equal(got.Caveats, want.Caveats) ||
		!got.IssuedAt.Equal(want.IssuedAt) || !got.NotBefore.Equal(want.NotBefore) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		return ForbiddenError{}
	}
	if err := grant.Authorize(capability.Use{
		Issuer: want.Issuer, Audience: want.Audiences[0], Subject: want.Subject,
		Tenant: want.Tenant, Resource: want.Resource, Operation: want.Operation, Caveats: want.Caveats,
	}); err != nil {
		return ForbiddenError{}
	}
	return nil
}

func validPrivacyDownloadOrigin(raw string) bool {
	// The pinned capability/v2 default caveat limit is 512 bytes. Origins must
	// fit that wire profile without changing or truncating the retained value.
	if !validPolicyText(raw, 512) || strings.ContainsAny(raw, "#\\*") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawFragment != "" || u.String() != raw || strings.HasSuffix(u.Host, ":") {
		return false
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() || address.Zone() != "" {
			return false
		}
	} else if strings.ContainsAny(host, ":%[]") {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	return true
}

// Format prevents retained identifiers and session/origin bindings from leaking.
func (PrivacyExportDownloadProofSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.PrivacyExportDownloadProofSpec(redacted)")
}
