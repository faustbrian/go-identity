package postgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// These tests isolate canonical signed observation and retained scope matching.
// Real committed joins, erased origins and consumed exact retries require the
// existing native PostgreSQL producer/consumer integration boundary.
func firstPasswordLookupFixture(t *testing.T) (*ReauthenticationService, firstPasswordLookupScope, auth.SignedReauthenticationRecord, *firstPasswordLookupTestReader) {
	t.Helper()
	record, _, _ := oauthConsumptionFixture(t)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	s := &ReauthenticationService{config: ReauthenticationConfig{Schema: "oauth_rp", Issuer: record.Issuer, Environment: record.Environment, Audience: record.Proof.Proof.Audience, VerificationKeys: map[string]ed25519.PublicKey{record.KeyID: bytes.Clone(private[ed25519.SeedSize:])}}}
	clear(private)
	wire, err := encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	origin := "AwMDAwMDAwMDAwMDAwMDAw"
	reader := &firstPasswordLookupTestReader{rows: &firstPasswordLookupTestRows{wire: wire, origin: &origin, version: strconv.FormatUint(record.Proof.SessionVersion, 10), count: 1}}
	scope := firstPasswordLookupScope{tenant: identity.TenantID(record.Proof.Proof.Tenant), user: identity.UserID(record.Proof.Proof.Subject), session: record.Proof.SessionID, proof: record.Proof.Proof.ID}
	return s, scope, record, reader
}

func TestFirstPasswordLookupReadsExactDetachedSignedRecord(t *testing.T) {
	s, scope, expected, reader := firstPasswordLookupFixture(t)
	got, origin, err := s.readFirstPasswordLookupRecord(t.Context(), reader, scope)
	if err != nil || !reflect.DeepEqual(got, expected) || origin != *reader.rows.origin || reader.calls != 1 || !reader.rows.closed {
		t.Fatal("original signed scoped observation changed", err)
	}
	if len(reader.args) != 6 || reader.args[0] != string(scope.proof) || reader.args[1] != string(scope.tenant) || reader.args[2] != string(scope.user) || reader.args[3] != scope.session || !bytes.Equal(reader.args[4].([]byte), bytes.Repeat([]byte{1}, 16)) || reader.args[5] != maximumOAuthReauthenticationRecordBytes {
		t.Fatal("native point query lost exact typed scope or payload budget")
	}
	clear(reader.rows.wire)
	if !bytes.Equal(got.Signature, expected.Signature) || got.Proof != expected.Proof {
		t.Fatal("returned metadata borrowed database row storage")
	}
}

func TestFirstPasswordLookupObservesOriginalExpiredMetadataWithoutRenewal(t *testing.T) {
	s, scope, record, reader := firstPasswordLookupFixture(t)
	key, err := NewReauthenticationSigningKey(record.KeyID, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	record.Proof.Proof.IssuedAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	record.Proof.Proof.ExpiresAt = record.Proof.Proof.IssuedAt.Add(time.Minute)
	record, err = key.sign(record)
	if err != nil {
		t.Fatal(err)
	}
	reader.rows.wire, err = encodeOAuthReauthenticationRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := s.readFirstPasswordLookupRecord(t.Context(), reader, scope)
	if err != nil || !reflect.DeepEqual(got, record) {
		t.Fatal("historical observation refreshed or rejected original expiry", err)
	}
}

func TestFirstPasswordLookupRejectsAbsentCorruptOrDifferentScope(t *testing.T) {
	for name, change := range map[string]func(*firstPasswordLookupScope, *firstPasswordLookupTestReader){
		"absent":            func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) { r.rows.count = 0 },
		"multiple rows":     func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) { r.rows.count = 2 },
		"corrupt wire":      func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) { r.rows.wire = []byte(`{}`) },
		"different tenant":  func(s *firstPasswordLookupScope, _ *firstPasswordLookupTestReader) { s.tenant = "different" },
		"different user":    func(s *firstPasswordLookupScope, _ *firstPasswordLookupTestReader) { s.user = "different" },
		"different session": func(s *firstPasswordLookupScope, _ *firstPasswordLookupTestReader) { s.session = "different" },
		"different version": func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) { r.rows.version = "4" },
		"missing origin":    func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) { r.rows.origin = nil },
		"callback as origin": func(s *firstPasswordLookupScope, r *firstPasswordLookupTestReader) {
			v := string(s.proof)
			r.rows.origin = &v
		},
		"zero origin": func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) {
			v := "AAAAAAAAAAAAAAAAAAAAAA"
			r.rows.origin = &v
		},
		"invalid signature": func(_ *firstPasswordLookupScope, r *firstPasswordLookupTestReader) {
			var record auth.SignedReauthenticationRecord
			if decodeRPOutput(r.rows.wire, &record) != nil {
				t.Fatal("invalid fixture record")
			}
			record.Signature[0]++
			r.rows.wire, _ = encodeOAuthReauthenticationRecord(record)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, scope, _, reader := firstPasswordLookupFixture(t)
			change(&scope, reader)
			got, origin, err := s.readFirstPasswordLookupRecord(t.Context(), reader, scope)
			if !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) || origin != "" || !reader.rows.closed {
				t.Fatal("absent or different original escaped scoped observation", err)
			}
		})
	}
}

func TestFirstPasswordLookupRetainsExactAuthenticatedOriginBindings(t *testing.T) {
	s, scope, record, reader := firstPasswordLookupFixture(t)
	origin := *reader.rows.origin
	retained := reauthenticationBinding{CallbackCommandID: identity.CommandID(scope.proof), ExpiresAt: record.Proof.Proof.ExpiresAt}
	retained.Input.Binding = rpStoredBinding(identity.CommandBinding{TenantID: scope.tenant, UserID: scope.user, CommandID: identity.CommandID(origin), RecordID: origin})
	retained.Input.Started = record.Proof.Proof.IssuedAt
	retained.Input.Account.Credential.Credential.ID = identity.CredentialID(record.CredentialID)
	retained.Input.Account.Credential.Credential.Version = record.CredentialVersion
	source := session.SessionSpec{TenantID: scope.tenant, UserID: scope.user, SessionID: scope.session, Version: record.Proof.SessionVersion}
	source.Authentication.CredentialID, source.Authentication.CredentialVersion = record.CredentialID, record.CredentialVersion
	if !s.matchesFirstPasswordLookup(scope, origin, record, retained, source) {
		t.Fatal("matching original callback/session/provider credential refused")
	}
	for name, change := range map[string]func(*reauthenticationBinding, *session.SessionSpec){
		"callback": func(r *reauthenticationBinding, _ *session.SessionSpec) {
			r.CallbackCommandID = identity.CommandID(origin)
		},
		"origin":           func(r *reauthenticationBinding, _ *session.SessionSpec) { r.Input.Binding.RecordID = "other" },
		"tenant":           func(r *reauthenticationBinding, _ *session.SessionSpec) { r.Input.Binding.TenantID = "other" },
		"original session": func(_ *reauthenticationBinding, s *session.SessionSpec) { s.SessionID = "other" },
		"original version": func(_ *reauthenticationBinding, s *session.SessionSpec) { s.Version++ },
		"provider credential": func(r *reauthenticationBinding, _ *session.SessionSpec) {
			r.Input.Account.Credential.Credential.ID = "other"
		},
		"source credential": func(_ *reauthenticationBinding, s *session.SessionSpec) { s.Authentication.CredentialVersion++ },
		// Started is database time; the proof may precede it by up to
		// identity.MaximumStampLead, and no further.
		"earliest original time": func(r *reauthenticationBinding, _ *session.SessionSpec) {
			r.Input.Started = r.Input.Started.Add(identity.MaximumStampLead + time.Nanosecond)
		},
		"original expiry": func(r *reauthenticationBinding, _ *session.SessionSpec) {
			r.ExpiresAt = r.ExpiresAt.Add(-time.Nanosecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, original := retained, source
			change(&candidate, &original)
			if s.matchesFirstPasswordLookup(scope, origin, record, candidate, original) {
				t.Fatal("different retained origin/session/credential/timing accepted")
			}
		})
	}
}

func TestFirstPasswordLookupPreservesOperationalFailureAndCancellation(t *testing.T) {
	s, scope, _, reader := firstPasswordLookupFixture(t)
	reader.failure = errors.New("private database failure")
	_, _, err := s.readFirstPasswordLookupRecord(t.Context(), reader, scope)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || err.Error() == reader.failure.Error() {
		t.Fatal("operational failure exposed internals or became invalid-proof", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = s.readFirstPasswordLookupRecord(ctx, reader, scope)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was not preserved", err)
	}
	for _, owner := range []*ReauthenticationService{nil, {}} {
		got, err := owner.LookupFirstPasswordReauthentication(t.Context(), scope.tenant, scope.user, scope.session, scope.proof)
		if !errors.Is(err, auth.ErrInvalidProof) || !reflect.DeepEqual(got, auth.SignedReauthenticationRecord{}) {
			t.Fatal("unconfigured owner manufactured first-password metadata", err)
		}
	}
}

type firstPasswordLookupTestReader struct {
	rows    *firstPasswordLookupTestRows
	failure error
	args    []any
	calls   int
}

func (r *firstPasswordLookupTestReader) Query(_ context.Context, _ string, args ...any) (oauthReauthenticationConsumptionRows, error) {
	r.calls++
	r.args = args
	return r.rows, r.failure
}

type firstPasswordLookupTestRows struct {
	wire    []byte
	origin  *string
	version string
	count   int
	read    int
	closed  bool
}

func (r *firstPasswordLookupTestRows) Next() bool { r.read++; return r.read <= r.count }
func (r *firstPasswordLookupTestRows) Err() error { return nil }
func (r *firstPasswordLookupTestRows) Close()     { r.closed = true }
func (r *firstPasswordLookupTestRows) Scan(values ...any) error {
	*values[0].(*[]byte) = bytes.Clone(r.wire)
	*values[1].(**string) = r.origin
	*values[2].(*string) = r.version
	return nil
}
