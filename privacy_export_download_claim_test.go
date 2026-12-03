package identity

import (
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
)

func privacyDownloadProofFixture(t *testing.T) PrivacyExportDownloadProofSpec {
	t.Helper()
	key, admission, artifact := privacyArtifactManifestFixture(t)
	manifest, err := key.SealExportManifestV1(admission, artifact)
	if err != nil {
		t.Fatal("could not authenticate fixture manifest", err)
	}
	return PrivacyExportDownloadProofSpec{
		Manifest: manifest, PublicationGeneration: 7,
		SessionID: "retained-download-session", SessionVersion: 3,
		Origin: "https://Portal.Example:8443", Issuer: "https://identity.example",
		Audience: "identity-download", ID: "original-download-capability",
		IssuedAt: time.Unix(10, 0).UTC(), ExpiresAt: time.Unix(310, 0).UTC(),
	}
}

func privacyDownloadExpectedPayload(s PrivacyExportDownloadProofSpec) capability.Payload {
	r := s.Manifest.Record()
	return capability.Payload{
		Version: 1, Issuer: s.Issuer, Audiences: []string{s.Audience},
		Subject: string(r.SubjectID), Tenant: string(r.TenantID), Resource: string(r.ExportID),
		Operation: "identity.privacy-export.download", ID: s.ID, MaxUses: 1,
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
	}
}

func privacyDownloadVerifiedGrant(t *testing.T, payload capability.Payload) capability.Grant {
	t.Helper()
	fixtureKey := []byte("0123456789abcdef0123456789abcdef")
	signer, err := capability.NewHMACSHA256Signer("privacy-download-key", fixtureKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(fixtureKey)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: payload.Issuer, ID: "privacy-download-key", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	now := payload.IssuedAt
	if payload.NotBefore.After(now) {
		now = payload.NotBefore
	}
	service, err := capability.NewService(capability.ServiceConfig{
		Issuer: payload.Issuer, Signer: signer, Resolver: keys,
		Clock: func() time.Time { return now }, Limits: capability.DefaultLimits(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := service.Issue(t.Context(), payload)
	if err != nil {
		t.Fatal("fixture did not produce a signed capability", err)
	}
	grant, err := service.Verify(t.Context(), proof, capability.Purpose(payload.Operation), payload.Audiences[0])
	if err != nil {
		t.Fatal("fixture did not verify signed capability", err)
	}
	return grant
}

func TestPrivacyDownloadProofBuildsExactPublishedManifestAndSessionPayload(t *testing.T) {
	spec := privacyDownloadProofFixture(t)
	// Non-UTC input denotes the same whole-second instants, not a new window.
	spec.IssuedAt = spec.IssuedAt.In(time.FixedZone("fixture", 3600))
	spec.ExpiresAt = spec.ExpiresAt.In(time.FixedZone("fixture", 3600))
	payload, err := BuildPrivacyExportDownloadProofPayload(spec)
	if err != nil || !reflect.DeepEqual(payload, privacyDownloadExpectedPayload(spec)) {
		t.Fatal("payload changed or omitted exact retained authority", err)
	}
	grant := privacyDownloadVerifiedGrant(t, payload)
	if err := AuthorizePrivacyExportDownloadProof(spec, grant); err != nil {
		t.Fatal("exact verified capability did not match independently retained metadata", err)
	}
	// Each result owns its map and audience; changing unsigned output cannot
	// modify the manifest or silently change the next issuance request.
	payload.Caveats["session_id"] = "changed-output"
	payload.Audiences[0] = "changed-output"
	again, err := BuildPrivacyExportDownloadProofPayload(spec)
	if err != nil || !reflect.DeepEqual(again, privacyDownloadExpectedPayload(spec)) {
		t.Fatal("unsigned payload output aliased retained authority", err)
	}
}

func TestPrivacyDownloadProofRejectsInvalidSpecWithoutReturningAuthority(t *testing.T) {
	for name, change := range map[string]func(*PrivacyExportDownloadProofSpec){
		"missing manifest":         func(s *PrivacyExportDownloadProofSpec) { s.Manifest = PrivacyExportSealedManifestV1{} },
		"missing publication":      func(s *PrivacyExportDownloadProofSpec) { s.PublicationGeneration = 0 },
		"missing session":          func(s *PrivacyExportDownloadProofSpec) { s.SessionID = "" },
		"malformed session":        func(s *PrivacyExportDownloadProofSpec) { s.SessionID = "private session" },
		"oversized session":        func(s *PrivacyExportDownloadProofSpec) { s.SessionID = strings.Repeat("s", 129) },
		"missing session version":  func(s *PrivacyExportDownloadProofSpec) { s.SessionVersion = 0 },
		"missing issuer":           func(s *PrivacyExportDownloadProofSpec) { s.Issuer = "" },
		"malformed issuer":         func(s *PrivacyExportDownloadProofSpec) { s.Issuer = "http://private.example" },
		"oversized issuer":         func(s *PrivacyExportDownloadProofSpec) { s.Issuer = "https://" + strings.Repeat("a", 250) },
		"missing audience":         func(s *PrivacyExportDownloadProofSpec) { s.Audience = "" },
		"malformed audience":       func(s *PrivacyExportDownloadProofSpec) { s.Audience = "private audience" },
		"missing capability ID":    func(s *PrivacyExportDownloadProofSpec) { s.ID = "" },
		"malformed capability ID":  func(s *PrivacyExportDownloadProofSpec) { s.ID = "private\ncapability" },
		"zero issue":               func(s *PrivacyExportDownloadProofSpec) { s.IssuedAt = time.Time{} },
		"zero expiry":              func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = time.Time{} },
		"negative Unix issue":      func(s *PrivacyExportDownloadProofSpec) { s.IssuedAt = time.Unix(-1, 0) },
		"out of range expiry":      func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"fractional issue":         func(s *PrivacyExportDownloadProofSpec) { s.IssuedAt = s.IssuedAt.Add(time.Nanosecond) },
		"fractional expiry":        func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Nanosecond) },
		"empty interval":           func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.IssuedAt },
		"reversed interval":        func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.IssuedAt.Add(-time.Second) },
		"overlong interval":        func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.IssuedAt.Add(5*time.Minute + time.Second) },
		"before artifact creation": func(s *PrivacyExportDownloadProofSpec) { s.IssuedAt = time.Unix(0, 0) },
		"after artifact expiry": func(s *PrivacyExportDownloadProofSpec) {
			s.ExpiresAt = time.UnixMicro(s.Manifest.Record().ExpiresAtMicroseconds).Add(time.Second)
			s.IssuedAt = s.ExpiresAt.Add(-time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec := privacyDownloadProofFixture(t)
			change(&spec)
			payload, err := BuildPrivacyExportDownloadProofPayload(spec)
			var invalid InvalidInputError
			if !errors.As(err, &invalid) || !reflect.DeepEqual(payload, capability.Payload{}) {
				t.Fatal("invalid spec returned unsigned authority", err)
			}
			if err := AuthorizePrivacyExportDownloadProof(spec, capability.Grant{}); !errors.As(err, &invalid) {
				t.Fatal("invalid retained spec was not distinguished from a denied grant", err)
			}
			if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), spec.SessionID) && spec.SessionID != "" {
				t.Fatal("invalid input error disclosed supplied metadata")
			}
		})
	}
}

func TestPrivacyDownloadProofRequiresExactRawHTTPSOrigin(t *testing.T) {
	for _, origin := range []string{
		"", "null", "http://portal.example", "HTTPS://portal.example", "https:portal.example", "https://",
		"https://user@portal.example", "https://portal.example/", "https://portal.example/path",
		"https://portal.example/%2f", "https://portal.example?", "https://portal.example?q=1",
		"https://portal.example#", "https://portal.example#fragment", "https://portal.example:",
		"https://portal.example:65536", "https://portal.example:wrong",
		"https://[not-an-ip]", "https://*.example", "https://portal.example\\private",
		" https://portal.example", "https://portal.example\n", "https://" + strings.Repeat("a", 505),
	} {
		spec := privacyDownloadProofFixture(t)
		spec.Origin = origin
		if payload, err := BuildPrivacyExportDownloadProofPayload(spec); err == nil || !reflect.DeepEqual(payload, capability.Payload{}) {
			t.Fatal("non-origin input produced a payload")
		}
	}
	for _, origin := range []string{"https://portal.example", "https://portal.example:0", "https://portal.example:443", "https://Portal.Example:8443", "https://127.0.0.1:8443", "https://[::1]:8443"} {
		spec := privacyDownloadProofFixture(t)
		spec.Origin = origin
		payload, err := BuildPrivacyExportDownloadProofPayload(spec)
		if err != nil || payload.Caveats["origin"] != origin {
			t.Fatal("valid raw origin changed or was refused", err)
		}
	}
}

func TestPrivacyDownloadProofWindowFitsArtifactMicrosecondBounds(t *testing.T) {
	spec := privacyDownloadProofFixture(t)
	key, admission, artifact := privacyArtifactManifestFixture(t)
	artifact.CreatedAtMicroseconds++
	artifact.ExpiresAtMicroseconds++
	var err error
	spec.Manifest, err = key.SealExportManifestV1(admission, artifact)
	if err != nil {
		t.Fatal(err)
	}
	spec.IssuedAt, spec.ExpiresAt = time.Unix(1, 0).UTC(), time.Unix(2, 0).UTC()
	if _, err := BuildPrivacyExportDownloadProofPayload(spec); err == nil {
		t.Fatal("whole-second truncation allowed issue before actual artifact creation")
	}
	spec.IssuedAt = time.Unix(2, 0).UTC()
	spec.ExpiresAt = spec.IssuedAt.Add(time.Second)
	if _, err := BuildPrivacyExportDownloadProofPayload(spec); err != nil {
		t.Fatal("one-second interval inside artifact bounds rejected", err)
	}
	spec.ExpiresAt = time.UnixMicro(artifact.ExpiresAtMicroseconds).Truncate(time.Second)
	spec.IssuedAt = spec.ExpiresAt.Add(-5 * time.Minute)
	if _, err := BuildPrivacyExportDownloadProofPayload(spec); err != nil {
		t.Fatal("maximum interval ending inside artifact expiry rejected", err)
	}
	spec.ExpiresAt = spec.ExpiresAt.Add(time.Second)
	spec.IssuedAt = spec.ExpiresAt.Add(-time.Minute)
	if _, err := BuildPrivacyExportDownloadProofPayload(spec); err == nil {
		t.Fatal("rounding artifact expiry upward extended download authority")
	}
}

func TestPrivacyDownloadProofDeniesAlteredVerifiedCapabilityMetadata(t *testing.T) {
	for name, change := range map[string]func(*capability.Payload){
		"issuer":             func(p *capability.Payload) { p.Issuer = "https://other.example" },
		"audience":           func(p *capability.Payload) { p.Audiences[0] = "other-download" },
		"extra audience":     func(p *capability.Payload) { p.Audiences = append(p.Audiences, "other-download") },
		"subject":            func(p *capability.Payload) { p.Subject = "AgICAgICAgICAgICAgICAg" },
		"tenant":             func(p *capability.Payload) { p.Tenant = "AgICAgICAgICAgICAgICAg" },
		"export":             func(p *capability.Payload) { p.Resource = "AgICAgICAgICAgICAgICAg" },
		"operation":          func(p *capability.Payload) { p.Operation = "identity.privacy-export.request" },
		"capability ID":      func(p *capability.Payload) { p.ID = "other-download-capability" },
		"bearer":             func(p *capability.Payload) { p.Subject, p.Bearer = "", true },
		"reusable":           func(p *capability.Payload) { p.MaxUses = 0 },
		"multiple uses":      func(p *capability.Payload) { p.MaxUses = 2 },
		"correlation":        func(p *capability.Payload) { p.CorrelationID = "unrequested-metadata" },
		"earlier issue":      func(p *capability.Payload) { p.IssuedAt = p.IssuedAt.Add(-time.Second) },
		"later issue":        func(p *capability.Payload) { p.IssuedAt = p.IssuedAt.Add(time.Second) },
		"earlier not before": func(p *capability.Payload) { p.NotBefore = p.NotBefore.Add(-time.Second) },
		"later not before":   func(p *capability.Payload) { p.NotBefore = p.NotBefore.Add(time.Second) },
		"earlier expiry":     func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(-time.Second) },
		"later expiry":       func(p *capability.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"no caveats":         func(p *capability.Payload) { p.Caveats = nil },
		"extra caveat":       func(p *capability.Payload) { p.Caveats["unexpected"] = "private" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := privacyDownloadProofFixture(t)
			payload := privacyDownloadExpectedPayload(spec)
			change(&payload)
			grant := privacyDownloadVerifiedGrant(t, payload)
			var forbidden ForbiddenError
			if err := AuthorizePrivacyExportDownloadProof(spec, grant); !errors.As(err, &forbidden) {
				t.Fatal("altered verified authority was not denied", err)
			}
		})
	}
	for caveat := range privacyDownloadExpectedPayload(privacyDownloadProofFixture(t)).Caveats {
		for _, missing := range []bool{false, true} {
			t.Run(caveat+"/"+strconv.FormatBool(missing), func(t *testing.T) {
				spec := privacyDownloadProofFixture(t)
				payload := privacyDownloadExpectedPayload(spec)
				if missing {
					delete(payload.Caveats, caveat)
				} else {
					payload.Caveats[caveat] += "-different"
				}
				grant := privacyDownloadVerifiedGrant(t, payload)
				if err := AuthorizePrivacyExportDownloadProof(spec, grant); err == nil {
					t.Fatal("missing or substituted required caveat authorized download")
				}
			})
		}
	}
	spec := privacyDownloadProofFixture(t)
	var forbidden ForbiddenError
	if err := AuthorizePrivacyExportDownloadProof(spec, capability.Grant{}); !errors.As(err, &forbidden) {
		t.Fatal("zero grant authorized download or returned an input failure", err)
	}
}

func TestPrivacyDownloadProofDoesNotAdoptGrantMetadataAsRetainedAuthority(t *testing.T) {
	spec := privacyDownloadProofFixture(t)
	grant := privacyDownloadVerifiedGrant(t, privacyDownloadExpectedPayload(spec))
	for name, change := range map[string]func(*PrivacyExportDownloadProofSpec){
		"session":                func(s *PrivacyExportDownloadProofSpec) { s.SessionID = "another-retained-session" },
		"session version":        func(s *PrivacyExportDownloadProofSpec) { s.SessionVersion++ },
		"publication generation": func(s *PrivacyExportDownloadProofSpec) { s.PublicationGeneration++ },
		"raw origin":             func(s *PrivacyExportDownloadProofSpec) { s.Origin = strings.ToLower(s.Origin) },
		"issuer":                 func(s *PrivacyExportDownloadProofSpec) { s.Issuer = "https://another.example" },
		"audience":               func(s *PrivacyExportDownloadProofSpec) { s.Audience = "another-download" },
		"original capability ID": func(s *PrivacyExportDownloadProofSpec) { s.ID = "another-original-capability" },
		"original issue":         func(s *PrivacyExportDownloadProofSpec) { s.IssuedAt = s.IssuedAt.Add(time.Second) },
		"original expiry":        func(s *PrivacyExportDownloadProofSpec) { s.ExpiresAt = s.ExpiresAt.Add(-time.Second) },
		"manifest": func(s *PrivacyExportDownloadProofSpec) {
			key, admission, artifact := privacyArtifactManifestFixture(t)
			artifact.ArchiveDigest[0]++
			var err error
			s.Manifest, err = key.SealExportManifestV1(admission, artifact)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			retained := spec
			change(&retained)
			if _, err := BuildPrivacyExportDownloadProofPayload(retained); err != nil {
				t.Fatal("alternate retained authority is invalid fixture", err)
			}
			if err := AuthorizePrivacyExportDownloadProof(retained, grant); err == nil {
				t.Fatal("grant overrode independently supplied original metadata")
			}
		})
	}
}

func TestPrivacyDownloadProofSpecFormattingRedactsSensitiveMetadata(t *testing.T) {
	spec := privacyDownloadProofFixture(t)
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, spec); got != "identity.PrivacyExportDownloadProofSpec(redacted)" {
			t.Fatal("download proof spec formatter disclosed metadata")
		}
	}
}
