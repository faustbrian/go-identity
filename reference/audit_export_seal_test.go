package reference

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditExportArtifactCipherBindsExactScope(t *testing.T) {
	key := [32]byte{0x71}
	scope := auditExportCipherTestScope()
	sealedBy, err := newAuditExportArtifactCipher(key, scope)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("private export facts")
	manifest, err := sealedBy.sealManifest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	chunk, err := sealedBy.sealChunk(7, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*auditExportSealScope){
		"tenant":        func(s *auditExportSealScope) { s.TenantID = "other-tenant" },
		"actor":         func(s *auditExportSealScope) { s.ActorID = "other-investigator" },
		"command":       func(s *auditExportSealScope) { s.CommandID = "AgICAgICAgICAgICAgICAg" },
		"investigation": func(s *auditExportSealScope) { s.InvestigationID = "other-investigation" },
		"audit":         func(s *auditExportSealScope) { s.AuditID = "other-export-event" },
		"query":         func(s *auditExportSealScope) { s.QueryDigest[0] ^= 1 },
		"request":       func(s *auditExportSealScope) { s.RequestDigest[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := scope
			change(&changed)
			other, err := newAuditExportArtifactCipher(key, changed)
			if err != nil {
				t.Fatal("valid alternate scope rejected", err)
			}
			got, err := other.openManifest(manifest)
			assertAuditExportSealDenied(t, got, err)
			got, err = other.openChunk(7, chunk)
			assertAuditExportSealDenied(t, got, err)
		})
	}
	other, err := newAuditExportArtifactCipher([32]byte{0x72}, scope)
	if err != nil {
		t.Fatal(err)
	}
	got, err := other.openManifest(manifest)
	assertAuditExportSealDenied(t, got, err)
	got, err = other.openChunk(7, chunk)
	assertAuditExportSealDenied(t, got, err)
}

func TestAuditExportArtifactCipherRejectsWrongPurposeIndexAndTampering(t *testing.T) {
	c, err := newAuditExportArtifactCipher([32]byte{0x73}, auditExportCipherTestScope())
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("private output")
	manifest, err := c.sealManifest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	chunk, err := c.sealChunk(0, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.openManifest(chunk)
	assertAuditExportSealDenied(t, got, err)
	got, err = c.openChunk(0, manifest)
	assertAuditExportSealDenied(t, got, err)
	got, err = c.openChunk(1, chunk)
	assertAuditExportSealDenied(t, got, err)

	for name, sealed := range map[string][]byte{"manifest": manifest, "chunk": chunk} {
		t.Run(name, func(t *testing.T) {
			for _, index := range []int{0, len(sealed) / 2, len(sealed) - 1} {
				changed := bytes.Clone(sealed)
				changed[index] ^= 1
				if name == "manifest" {
					got, err = c.openManifest(changed)
				} else {
					got, err = c.openChunk(0, changed)
				}
				assertAuditExportSealDenied(t, got, err)
			}
		})
	}
}

func TestAuditExportArtifactCipherRandomizesAndPreservesOwnership(t *testing.T) {
	scope := auditExportCipherTestScope()
	c, err := newAuditExportArtifactCipher([32]byte{0x74}, scope)
	if err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string]struct {
		seal func([]byte) ([]byte, error)
		open func([]byte) ([]byte, error)
	}{
		"manifest": {c.sealManifest, c.openManifest},
		"chunk": {
			func(p []byte) ([]byte, error) { return c.sealChunk(127, p) },
			func(s []byte) ([]byte, error) { return c.openChunk(127, s) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			plaintext := []byte("caller-owned private output")
			original := bytes.Clone(plaintext)
			first, err := pair.seal(plaintext)
			if err != nil {
				t.Fatal(err)
			}
			second, err := pair.seal(plaintext)
			if err != nil || bytes.Equal(first, second) {
				t.Fatal("identical plaintext did not receive a fresh nonce", err)
			}
			if !bytes.Equal(plaintext, original) || bytes.Contains(first, plaintext) {
				t.Fatal("sealing changed or exposed caller plaintext")
			}
			plaintext[0] ^= 1
			sealedCopy := bytes.Clone(first)
			opened, err := pair.open(first)
			if err != nil || !bytes.Equal(opened, original) || !bytes.Equal(first, sealedCopy) {
				t.Fatal("opening changed ciphertext or plaintext ownership", err)
			}
			opened[0] ^= 1
			again, err := pair.open(first)
			if err != nil || !bytes.Equal(again, original) {
				t.Fatal("opening retained caller-owned plaintext", err)
			}
		})
	}
}

func TestAuditExportArtifactCipherEnforcesArtifactBounds(t *testing.T) {
	c, err := newAuditExportArtifactCipher([32]byte{0x75}, auditExportCipherTestScope())
	if err != nil {
		t.Fatal(err)
	}
	// Random-nonce AES-GCM prepends a 12-byte nonce and appends a 16-byte tag.
	const overhead = 12 + 16
	for _, size := range []int{0, (128 << 10) - overhead} {
		plaintext := bytes.Repeat([]byte{0x61}, size)
		sealed, err := c.sealManifest(plaintext)
		if err != nil || len(sealed) != size+overhead {
			t.Fatal("valid manifest bound rejected", size, err)
		}
		opened, err := c.openManifest(sealed)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatal("valid manifest bound did not round trip", size, err)
		}
	}
	got, err := c.sealManifest(make([]byte, (128<<10)-overhead+1))
	assertAuditExportSealDenied(t, got, err)
	for _, size := range []int{0, overhead - 1, (128 << 10) + 1} {
		got, err := c.openManifest(make([]byte, size))
		assertAuditExportSealDenied(t, got, err)
	}
	for _, size := range []int{1, 512 << 10} {
		plaintext := bytes.Repeat([]byte{0x62}, size)
		sealed, err := c.sealChunk(127, plaintext)
		if err != nil || len(sealed) != size+overhead {
			t.Fatal("valid chunk bound rejected", size, err)
		}
		opened, err := c.openChunk(127, sealed)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatal("valid chunk bound did not round trip", size, err)
		}
	}
	for _, size := range []int{0, (512 << 10) + 1} {
		got, err := c.sealChunk(0, make([]byte, size))
		assertAuditExportSealDenied(t, got, err)
	}
	for _, size := range []int{0, overhead, (512 << 10) + overhead + 1} {
		got, err := c.openChunk(0, make([]byte, size))
		assertAuditExportSealDenied(t, got, err)
	}
	for _, index := range []uint32{128, ^uint32(0)} {
		got, err := c.sealChunk(index, []byte("output"))
		assertAuditExportSealDenied(t, got, err)
		got, err = c.openChunk(index, make([]byte, overhead+1))
		assertAuditExportSealDenied(t, got, err)
	}
}

func TestAuditExportArtifactCipherRejectsMalformedScope(t *testing.T) {
	valid := auditExportCipherTestScope()
	for _, bad := range []string{"", "has space", "line\nbreak", "\x1f", "\x7f", "é", strings.Repeat("a", 129)} {
		for name, change := range map[string]func(*auditExportSealScope){
			"tenant":        func(s *auditExportSealScope) { s.TenantID = identity.TenantID(bad) },
			"actor":         func(s *auditExportSealScope) { s.ActorID = identity.UserID(bad) },
			"investigation": func(s *auditExportSealScope) { s.InvestigationID = identity.InvestigationID(bad) },
			"audit":         func(s *auditExportSealScope) { s.AuditID = identity.AuditID(bad) },
		} {
			t.Run(name, func(t *testing.T) {
				scope := valid
				change(&scope)
				_, err := newAuditExportArtifactCipher([32]byte{0x76}, scope)
				assertAuditExportSealDenied(t, nil, err)
			})
		}
	}
	for name, change := range map[string]func(*auditExportSealScope){
		"empty command": func(s *auditExportSealScope) { s.CommandID = "" },
		"bad command":   func(s *auditExportSealScope) { s.CommandID = "not-a-command" },
		"zero command":  func(s *auditExportSealScope) { s.CommandID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"same event":    func(s *auditExportSealScope) { s.AuditID = identity.AuditID(s.InvestigationID) },
		"zero query":    func(s *auditExportSealScope) { s.QueryDigest = [32]byte{} },
		"zero request":  func(s *auditExportSealScope) { s.RequestDigest = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			scope := valid
			change(&scope)
			_, err := newAuditExportArtifactCipher([32]byte{0x76}, scope)
			assertAuditExportSealDenied(t, nil, err)
		})
	}
	_, err := newAuditExportArtifactCipher([32]byte{}, valid)
	assertAuditExportSealDenied(t, nil, err)
	var zero auditExportArtifactCipher
	got, err := zero.sealManifest([]byte("output"))
	assertAuditExportSealDenied(t, got, err)
	got, err = zero.openManifest(make([]byte, 29))
	assertAuditExportSealDenied(t, got, err)
	got, err = zero.sealChunk(0, []byte("output"))
	assertAuditExportSealDenied(t, got, err)
	got, err = zero.openChunk(0, make([]byte, 29))
	assertAuditExportSealDenied(t, got, err)
}

func auditExportCipherTestScope() auditExportSealScope {
	return auditExportSealScope{
		TenantID: "tenant-1", ActorID: "investigator-1", CommandID: "AQEBAQEBAQEBAQEBAQEBAQ",
		InvestigationID: "investigation-1", AuditID: "export-event-1",
		QueryDigest: [32]byte{0x21}, RequestDigest: [32]byte{0x22},
	}
}

func assertAuditExportSealDenied(t *testing.T, got []byte, err error) {
	t.Helper()
	if got != nil || !errors.Is(err, errInvalidAuditExportSeal) {
		t.Fatal("invalid export ciphertext did not fail without plaintext")
	}
	if err.Error() != "identity/reference: invalid export artifact" {
		t.Fatal("export cipher returned an unsanitized error")
	}
}
