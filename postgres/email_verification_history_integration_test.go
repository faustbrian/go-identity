//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestEmailVerificationHistoryNumericOrderAndOverflow(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (EmailVerificationHistoryMigrationSource{Base: LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','numeric-history','active',1);
INSERT INTO identity.email_verification_tracking(tenant_id,user_id,command_id) VALUES('tenant','numeric-history','AQEBAQEBAQEBAQEBAQEBAQ');
INSERT INTO identity.email_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
SELECT 'tenant','numeric-history','email',rtrim(translate(encode(int8send(1)||int8send(v),'base64'),'+/','-_'),'='),v,CASE WHEN v=1 THEN 1 ELSE 2 END,CASE WHEN v=1 THEN 1 ELSE 2 END,false,timestamptz '2026-12-01 00:00:00+00'+v*interval '1 second',CASE WHEN v=1 THEN NULL ELSE timestamptz '2026-12-01 00:00:00+00' END FROM generate_series(1,12::bigint)v`); err != nil {
		t.Fatal("seed actual native schema with a retained twelve-version chain", err)
	}
	read := func(want int) {
		t.Helper()
		w, _, _ := privacyCutFixture(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		w.state.tx = tx
		rows, err := w.Query(w.state.ctx, emailVerificationHistoryExportSQL, "tenant", "numeric-history", maximumEmailVerificationHistoryExport+1)
		if err != nil {
			t.Fatal("execute exact history query with the closed Work binary profile", err)
		}
		retained, err := readEmailVerificationHistory(rows)
		if want > maximumEmailVerificationHistoryExport {
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) {
				t.Fatal("overflow returned a usable history prefix")
			}
			return
		}
		if err != nil || len(retained) != want {
			t.Fatal("retained numeric history read failed", len(retained), err)
		}
		for index, row := range retained {
			if row.IdentifierVersion != uint64(index+1) {
				t.Fatalf("numeric version %d moved to ordinal %d", row.IdentifierVersion, index+1)
			}
		}
		current := emailHistoryIdentifier{ID: "email", CanonicalValue: "first@example.invalid", Version: uint64(want), VerificationVersion: 2, State: identity.VerificationVerified, Verified: true, VerifiedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
		content, err := encodeEmailHistoryExport([]emailHistoryIdentifier{current}, retained)
		if err != nil || len(content) == 0 {
			t.Fatal("valid twelve-version native history was not portable", err)
		}
		var projection struct {
			History []struct {
				Version uint64 `json:"identifier_version"`
			} `json:"verification_history"`
		}
		if json.Unmarshal(content, &projection) != nil || len(projection.History) != want {
			t.Fatal("ordered native history was lost from the selected projection")
		}
		for index, row := range projection.History {
			if row.Version != uint64(index+1) {
				t.Fatal("selected projection reordered the retained numeric versions")
			}
		}
	}
	read(12)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.email_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at)
SELECT 'tenant','numeric-history','email',rtrim(translate(encode(int8send(1)||int8send(v),'base64'),'+/','-_'),'='),v,2,2,false,timestamptz '2026-12-01 00:00:00+00'+v*interval '1 second',timestamptz '2026-12-01 00:00:00+00' FROM generate_series(13,10000::bigint)v`); err != nil {
		t.Fatal("seed retained history overflow", err)
	}
	read(10000)
}
