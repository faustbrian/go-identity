package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPartitionedPrivacySessionExportRequiresOriginalWork(t *testing.T) {
	sessions, anonymous, err := NewPartitionedSessionPrivacyExportContributors(Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*PartitionedSessionPrivacyExportContributor{sessions, anonymous} {
		if cut, err := owner.CapturePrivacyExportCut(context.Background(), kernel.PrivacyExportCutWork{}); err == nil || cut != 0 {
			t.Fatal("unowned cut became tracked evidence")
		}
		if result, err := owner.CapturePrivacyExportFragment(context.Background(), kernel.PrivacyExportFragmentWork{}); err == nil || result != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("unowned fragment became absence or data")
		}
	}
	for _, config := range []Config{{}, {Schema: "bad.schema", MaximumDuration: time.Second}, {Schema: "valid", MaximumDuration: time.Minute + time.Nanosecond}} {
		if sessions, anonymous, err := NewPartitionedSessionPrivacyExportContributors(config); err == nil || sessions != nil || anonymous != nil {
			t.Fatal("invalid pair partially constructed")
		}
	}
}

type privacyPartitionTestRows struct {
	rows   []privacySessionExportRow
	kinds  []string
	next   int
	closed bool
}

func (r *privacyPartitionTestRows) Next() bool { r.next++; return r.next <= len(r.rows) }
func (r *privacyPartitionTestRows) Close()     { r.closed = true }
func (*privacyPartitionTestRows) Err() error   { return nil }
func (r *privacyPartitionTestRows) Scan(dest ...any) error {
	row := r.rows[r.next-1]
	values := []string{row.id, row.issuedAt, row.expiresAt, row.lastActivityAt, r.kinds[r.next-1]}
	for i := range values {
		*dest[i].(*string) = values[i]
	}
	return nil
}

func TestPartitionedPrivacySessionExportClosedClassification(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		rows := &privacyPartitionTestRows{}
		for i, kind := range []string{"1", "2", "3", "4", "5"} {
			rows.rows = append(rows.rows, privacySessionExportFixture(fmt.Sprintf("session-%d", i)))
			rows.kinds = append(rows.kinds, kind)
		}
		got, err := readPartitionedPrivacySessionExportRows(rows, anonymous)
		want := 4
		if anonymous {
			want = 1
		}
		if err != nil || len(got) != want || !rows.closed {
			t.Fatal("closed native kinds not partitioned", len(got), err)
		}
		if anonymous && got[0].id != "session-1" {
			t.Fatal("anonymous partition borrowed ordinary row")
		}
	}
	for _, kind := range []string{"", "0", "6", "256", "-1", "2.0", "2e0", `"2"`, "null", "{}"} {
		for _, anonymous := range []bool{false, true} {
			rows := &privacyPartitionTestRows{rows: []privacySessionExportRow{privacySessionExportFixture("retained")}, kinds: []string{kind}}
			if got, err := readPartitionedPrivacySessionExportRows(rows, anonymous); err == nil || got != nil || !rows.closed {
				t.Fatal("unknown native classification became data or absence", kind, anonymous, err)
			}
		}
	}
	for _, anonymous := range []bool{false, true} {
		row := privacySessionExportFixture("retained")
		row.issuedAt = "invalid"
		kind := "1"
		if !anonymous {
			kind = "2"
		}
		if got, err := readPartitionedPrivacySessionExportRows(&privacyPartitionTestRows{rows: []privacySessionExportRow{row}, kinds: []string{kind}}, anonymous); err == nil || got != nil {
			t.Fatal("invalid opposite-owner metadata became absence")
		}
		rows := &privacyPartitionTestRows{}
		for i := 0; i <= privacySessionExportMaxRows; i++ {
			rows.rows = append(rows.rows, privacySessionExportFixture(fmt.Sprintf("retained-%03d", i)))
			rows.kinds = append(rows.kinds, "2")
		}
		if got, err := readPartitionedPrivacySessionExportRows(rows, anonymous); err == nil || got != nil {
			t.Fatal("complete subject bound applied after filtering")
		}
	}
}
