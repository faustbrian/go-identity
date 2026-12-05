package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestDisposedRotationReplayRetainsOriginalFamilyVersionAndProof(t *testing.T) {
	row, lookup, command := disposedRotationReplayFixture(t)
	got, err := row.disposedEvidence("tenant-a", lookup, 3)
	want := replayEvidence{user: "subject-a", family: "known-family", version: 3, lookup: lookup,
		rotation: command, source: [32]byte{9}, expires: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)}
	if err != nil || got != want {
		t.Fatal("disposed predecessor did not retain its original family proof", err)
	}
	if got.version == 7 {
		t.Fatal("session before-version replaced original family version")
	}
	for _, tc := range []struct {
		name          string
		change        func(*retainedReplayRow)
		familyVersion uint64
	}{
		{name: "source still present", change: func(n *retainedReplayRow) { n.record = []byte(`{}`) }},
		{name: "successor still present", change: func(n *retainedReplayRow) { n.successorAbsent = false }},
		{name: "JSON null source", change: func(n *retainedReplayRow) { n.record = []byte(`null`) }},
		{name: "wrong rotation user", change: func(n *retainedReplayRow) { n.rotationUser = "another-subject" }},
		{name: "wrong rotation session", change: func(n *retainedReplayRow) { n.rotationID = "another-session" }},
		{name: "wrong rotation family", change: func(n *retainedReplayRow) { n.rotationFamily = "another-family" }},
		{name: "wrong rotation version", change: func(n *retainedReplayRow) { n.rotationBefore = "8" }},
		{name: "unretired claim", change: func(n *retainedReplayRow) { n.retired = false }},
		{name: "missing command", change: func(n *retainedReplayRow) { n.command = nil }},
		{name: "short source digest", change: func(n *retainedReplayRow) { n.hash = []byte{9} }},
		{name: "zero source digest", change: func(n *retainedReplayRow) { n.hash = make([]byte, 32) }},
		{name: "invalid predecessor version", change: func(n *retainedReplayRow) { n.before = "7.0"; n.rotationBefore = "7.0" }},
		{name: "zero predecessor version", change: func(n *retainedReplayRow) { n.before = "0"; n.rotationBefore = "0" }},
		{name: "invalid expiry", change: func(n *retainedReplayRow) { n.expires = "infinity" }},
		{name: "noncanonical expiry", change: func(n *retainedReplayRow) { n.expires = "2026-12-06T00:00:00+00:00" }},
		{name: "zero family version"},
		{name: "saturated family version", familyVersion: ^uint64(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := row
			if tc.change != nil {
				tc.change(&candidate)
			}
			familyVersion := tc.familyVersion
			if tc.change != nil {
				familyVersion = 3
			}
			if got, err := candidate.disposedEvidence("tenant-a", lookup, familyVersion); err == nil || got != (replayEvidence{}) {
				t.Fatal("incomplete disposed lineage yielded replay authority", err)
			}
		})
	}
}

func TestDisposedRotationMarkerRequiresCanonicalPositiveFrozenFamilyVersion(t *testing.T) {
	for _, tc := range []struct {
		name, cascade, generation, familyVersion string
		want                                     uint64
	}{
		{"exact marker", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "3", 3},
		{"largest usable family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "18446744073709551614", ^uint64(0) - 1},
		{"largest generation", "AAAAAAAAAAAAAAAAAAAAAQ", "18446744073709551615", "3", 3},
		{"zero family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "0", 0},
		{"saturated family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "18446744073709551615", 0},
		{"overflow family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "18446744073709551616", 0},
		{"fractional family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "3.5", 0},
		{"scaled family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "3.0", 0},
		{"noncanonical family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "03", 0},
		{"missing family version", "AAAAAAAAAAAAAAAAAAAAAQ", "1", "", 0},
		{"invalid cascade", "invalid", "1", "3", 0},
		{"zero generation", "AAAAAAAAAAAAAAAAAAAAAQ", "0", "3", 0},
		{"scaled generation", "AAAAAAAAAAAAAAAAAAAAAQ", "1.0", "3", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := &rotationReplayRows{values: [][]any{{tc.cascade, tc.generation, tc.familyVersion}}}
			if !rows.Next() {
				t.Fatal("marker fixture missing")
			}
			got, err := scanDisposedRotationMarker(rows)
			if got != tc.want || (err == nil) != (tc.want != 0) {
				t.Fatal("invalid marker authorized frozen family proof", err)
			}
		})
	}
}

func TestIntactRotationReplayDoesNotRequireDispositionSchema(t *testing.T) {
	source, _, _ := identifierSessionFixture(t)
	spec, _ := source.Bindings()
	vector, _ := spec.Authority.Bindings()
	encoded, _, err := encodeRecord(source)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := source.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	row, _, command := disposedRotationReplayFixture(t)
	hash := sha256.Sum256(encoded)
	row.record, row.hash, row.successorAbsent = encoded, hash[:], false
	row.user, row.id, row.family, row.before = string(spec.UserID), spec.SessionID, spec.FamilyID, strconv.FormatUint(spec.Version, 10)
	row.rotationUser, row.rotationID, row.rotationFamily, row.rotationBefore = row.user, row.id, row.family, row.before
	row.expires = lifetime.AbsoluteExpiresAt.UTC().Format(storedTimeLayout)
	query := &rotationReplayQuery{responses: []*rotationReplayRows{replayFixtureRows(row)}}
	got, found, err := readReplayEvidenceFrom(context.Background(), query, &Repository{schema: "session_store"}, spec.TenantID, spec.Lookup, false)
	want := replayEvidence{user: spec.UserID, family: spec.FamilyID, version: vector.SessionFamily.Version, lookup: spec.Lookup,
		rotation: command, source: hash, expires: lifetime.AbsoluteExpiresAt}
	if err != nil || !found || got != want || query.calls != 1 {
		t.Fatal("intact replay evidence changed or required new schema", err)
	}
}

func TestRotationReplayOnlyReadsDispositionAfterBothSQLNullSnapshots(t *testing.T) {
	row, lookup, _ := disposedRotationReplayFixture(t)
	for _, tc := range []struct {
		name      string
		source    []byte
		successor []byte
	}{
		{"malformed source", []byte(`{}`), nil},
		{"JSON null source", []byte(`null`), nil},
		{"empty source", []byte{}, nil},
		{"half-disposed", nil, []byte(`{}`)},
		{"JSON null successor", nil, []byte(`null`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := row
			candidate.record, candidate.successorAbsent = tc.source, tc.successor == nil
			query := &rotationReplayQuery{responses: []*rotationReplayRows{replayFixtureRows(candidate)}}
			got, found, err := readReplayEvidenceFrom(context.Background(), query, &Repository{schema: "session_store"}, "tenant-a", lookup, false)
			if err == nil || found || got != (replayEvidence{}) || query.calls != 1 {
				t.Fatal("non-disposed corruption reached disposal fallback", err)
			}
		})
	}
	for _, locked := range []bool{false, true} {
		t.Run("disposed locked="+strconv.FormatBool(locked), func(t *testing.T) {
			marker := &rotationReplayRows{values: [][]any{{"AAAAAAAAAAAAAAAAAAAAAQ", "1", "3"}}}
			initial := replayFixtureRows(row)
			query := &rotationReplayQuery{responses: []*rotationReplayRows{initial, marker}}
			got, found, err := readReplayEvidenceFrom(context.Background(), query, &Repository{schema: "session_store"}, "tenant-a", lookup, locked)
			if err != nil || !found || got.version != 3 || got.source != ([32]byte{9}) || !initial.closed || !marker.closed {
				t.Fatal("disposed fallback lost proof or borrowed cursor ownership", err)
			}
		})
	}
}

func TestRotationReplayRejectsMissingOrAmbiguousDisposalEvidence(t *testing.T) {
	row, lookup, _ := disposedRotationReplayFixture(t)
	for _, tc := range []struct {
		name string
		rows *rotationReplayRows
	}{
		{"missing retained cascade or committed journals", &rotationReplayRows{}},
		{"duplicate retained marker", &rotationReplayRows{values: [][]any{{"AAAAAAAAAAAAAAAAAAAAAQ", "1", "3"}, {"AAAAAAAAAAAAAAAAAAAAAQ", "1", "3"}}}},
		{"invalid frozen family version", &rotationReplayRows{values: [][]any{{"AAAAAAAAAAAAAAAAAAAAAQ", "1", "0"}}}},
		{"cursor failure", &rotationReplayRows{err: errors.New("read failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := &rotationReplayQuery{responses: []*rotationReplayRows{replayFixtureRows(row), tc.rows}}
			got, found, err := readReplayEvidenceFrom(context.Background(), query, &Repository{schema: "session_store"}, "tenant-a", lookup, false)
			if err == nil || found || got != (replayEvidence{}) || !tc.rows.closed {
				t.Fatal("missing or contradictory retained disposition admitted", err)
			}
		})
	}
}

func disposedRotationReplayFixture(t *testing.T) (retainedReplayRow, session.TokenDigest, identity.CommandID) {
	t.Helper()
	command, err := identity.ParseCommandID("AAAAAAAAAAAAAAAAAAAAAQ")
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	hash := [32]byte{9}
	return retainedReplayRow{hash: hash[:], user: "subject-a", id: "known-session", family: "known-family", before: "7",
			command: key[:], expires: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC).Format(storedTimeLayout), retired: true, successorAbsent: true,
			rotationUser: "subject-a", rotationID: "known-session", rotationFamily: "known-family", rotationBefore: "7"},
		session.TokenDigest{KeyVersion: 1, Sum: [32]byte{2}}, command
}

func replayFixtureRows(n retainedReplayRow) *rotationReplayRows {
	return &rotationReplayRows{values: [][]any{{n.record, n.hash, n.user, n.id, n.family, n.before, n.command, n.expires,
		n.retired, n.rotationUser, n.rotationID, n.rotationFamily, n.rotationBefore, n.successorAbsent}}}
}

type rotationReplayRows struct {
	values   [][]any
	position int
	closed   bool
	err      error
}

func (r *rotationReplayRows) Next() bool {
	if r.closed || r.position == len(r.values) {
		return false
	}
	r.position++
	return true
}

func (r *rotationReplayRows) Scan(destinations ...any) error {
	if r.position == 0 || len(destinations) != len(r.values[r.position-1]) {
		return errors.New("unexpected replay projection")
	}
	for i, value := range r.values[r.position-1] {
		switch destination := destinations[i].(type) {
		case *[]byte:
			*destination = value.([]byte)
		case *string:
			*destination = value.(string)
		case *bool:
			*destination = value.(bool)
		default:
			return fmt.Errorf("unexpected replay destination %T", destination)
		}
	}
	return nil
}

func (r *rotationReplayRows) Close()     { r.closed = true }
func (r *rotationReplayRows) Err() error { return r.err }

type rotationReplayQuery struct {
	responses []*rotationReplayRows
	calls     int
}

func (q *rotationReplayQuery) Query(_ context.Context, _ string, _ ...any) (*rotationReplayRows, error) {
	if q.calls > 0 && !q.responses[q.calls-1].closed {
		return nil, errors.New("previous borrowed cursor still open")
	}
	if q.calls == len(q.responses) {
		return nil, errors.New("unexpected replay fallback")
	}
	result := q.responses[q.calls]
	q.calls++
	return result, nil
}
