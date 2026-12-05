//go:build integration

package postgres

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePreferencePopulatedNativeAccessPaths(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool, config, credentials := preferenceFixture(t, ctx)
	store, err := NewPreferenceStore(pool, config, credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	var first identity.CommandID
	for index, locale := range []string{"fi", "en", "fi"} {
		id, _ := identity.NewCommandID()
		if index == 0 {
			first = id
		}
		if _, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: key, ExpectedVersion: uint64(index), Locale: locale, ConsentNoticeVersion: 7, CommandID: id}); err != nil {
			t.Fatal(err)
		}
	}
	workerConfig := preferenceAnonymizationConfig(t)
	scope := preferenceAnonymizationAdmission(t, ctx, pool, key, first, workerConfig)
	installPreferenceAnonymization(t, ctx, pool)
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user';
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'locale-tenant','plan-'||n,'active',1 FROM generate_series(1,12000) n;
 INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('sparse','plan-sparse','active',1),('dense-history','plan-dense','active',1);
 INSERT INTO identity_i18n.preferences(tenant_id,subject_id,locale,version,notice_version,checkpoint)
 SELECT tenant_id,user_id,'en',8,7,8 FROM identity.users WHERE user_id LIKE 'plan-%';
 INSERT INTO identity_i18n.preference_updates(command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,fingerprint)
 SELECT 'plan-update-'||p.tenant_id||'-'||p.subject_id||'-'||n,p.tenant_id,p.subject_id,'en',n,7,n,1,1,decode(repeat('01',32),'hex')
 FROM identity_i18n.preferences p CROSS JOIN generate_series(1,8) n WHERE p.subject_id LIKE 'plan-%';
 INSERT INTO identity_i18n.preference_updates(command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,fingerprint)
 SELECT 'plan-update-dense-'||n,'dense-history','plan-dense','fi',n,7,n,1,1,decode(repeat('02',32),'hex') FROM generate_series(9,4096) n;
 ANALYZE identity_i18n.preference_updates; ANALYZE identity_i18n.preferences;
 ANALYZE identity_i18n.user_anonymize_preferences; ANALYZE identity.user_anonymize_consumers;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.commands;`)
	worker, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	var server string
	if err := pool.Raw().QueryRow(ctx, `SHOW server_version`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Log("synthetic PostgreSQL", server, "12000 dense-tenant subjects, 4096-row selected history, sparse tenant, missing subject; no production latency claim")
	// Obtain canonical bytes only from the actual native final mutation, then
	// roll it back. Each measured statement below starts from the same state.
	proofTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provisional, err := worker.stage(ctx, proofTx, scope, 8)
	if err != nil || !provisional.Acknowledgement.Valid() {
		_ = proofTx.Rollback(ctx)
		t.Fatal("native final checkpoint fixture unavailable", err)
	}
	proof := provisional.Acknowledgement.Record()
	wire, _ := provisional.Acknowledgement.MarshalBinary()
	if err := proofTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The native admission, rather than a representation conversion in this
	// fixture, supplies the command identity passed to production progress SQL.
	admissionTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, admissionTx, scope, worker.selection)
	if err != nil {
		_ = admissionTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := admissionTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	manifest, epoch := admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)
	progressArgs := []any{string(scope.TenantID), string(scope.CascadeID), "1", string(scope.UserID), string(admission.CommandID), admission.ManifestVersion, epoch}
	for _, test := range []struct {
		name, sql, prepare string
		args               []any
		erased             int
		payloadScope       []any
		indexed            bool
	}{
		{"batch dense tenant", eraseUserAnonymizePreferenceBatchSQL, "", []any{"locale-tenant", "plan-12000", "0", 1}, 1, []any{"locale-tenant", "plan-12000"}, true},
		{"batch sparse tenant", eraseUserAnonymizePreferenceBatchSQL, "", []any{"sparse", "plan-sparse", "0", 1}, 1, []any{"sparse", "plan-sparse"}, true},
		{"batch maximum boundary", eraseUserAnonymizePreferenceBatchSQL, "", []any{"dense-history", "plan-dense", "0", 1024}, 1024, []any{"dense-history", "plan-dense"}, true},
		{"batch after erased prefix", eraseUserAnonymizePreferenceBatchSQL, "prefix", []any{"dense-history", "plan-dense", "3072", 1024}, 4096, []any{"dense-history", "plan-dense"}, true},
		{"batch missing subject", eraseUserAnonymizePreferenceBatchSQL, "", []any{"locale-tenant", "missing", "0", 1}, 0, []any{"locale-tenant", "missing"}, true},
		{"batch missing tenant", eraseUserAnonymizePreferenceBatchSQL, "", []any{"missing", "plan-12000", "0", 1}, 0, []any{"missing", "plan-12000"}, true},
		{"remaining dense", userAnonymizePreferenceRemainingSQL, "", []any{"dense-history", "plan-dense", "0"}, -1, nil, true},
		{"remaining after erased prefix", userAnonymizePreferenceRemainingSQL, "prefix", []any{"dense-history", "plan-dense", "3072"}, -1, nil, true},
		{"remaining missing", userAnonymizePreferenceRemainingSQL, "", []any{"locale-tenant", "missing", "0"}, -1, nil, true},
		{"retained history sparse", userAnonymizePreferenceAnyHistorySQL, "", []any{"sparse", "plan-sparse"}, -1, nil, false},
		{"retained history missing", userAnonymizePreferenceAnyHistorySQL, "", []any{"sparse", "missing"}, -1, nil, false},
		{"close current projection", closeUserAnonymizePreferenceSQL, "", []any{string(scope.TenantID), string(scope.UserID), "4"}, -1, nil, false},
		{"insert original progress", insertUserAnonymizePreferenceProgressSQL, "", []any{string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), "1", manifest, string(admission.CommandID), epoch, "3", "3", "4", true}, -1, nil, false},
		{"lock pending progress", lockUserAnonymizePreferenceProgressSQL, "pending", progressArgs, -1, nil, false},
		{"advance actual cursor", advanceUserAnonymizePreferenceCursorSQL, "pending", []any{string(scope.TenantID), string(scope.CascadeID), "1", "1", "3"}, -1, nil, false},
		{"stale cursor compare and swap", advanceUserAnonymizePreferenceCursorSQL, "pending", []any{string(scope.TenantID), string(scope.CascadeID), "1", "0", "2"}, -1, nil, false},
		{"missing progress", lockUserAnonymizePreferenceProgressSQL, "", progressArgs, -1, nil, false},
		{"final tombstone", userAnonymizePreferenceTombstoneSQL, "pending", []any{string(scope.TenantID), string(scope.UserID), true, "3", "4"}, -1, nil, false},
		{"absent tombstone", userAnonymizePreferenceTombstoneSQL, "", []any{string(scope.TenantID), "missing", false, "0", "1"}, -1, nil, false},
		{"complete original checkpoint", completeUserAnonymizePreferenceSQL, "drained", []any{string(scope.TenantID), string(scope.CascadeID), "1", "applied", time.UnixMicro(proof.OccurredAtMicroseconds).UTC(), int64(proof.EvidenceKeyVersion), wire}, -1, nil, false},
		{"authenticated checkpoint", readUserAnonymizePreferenceCheckpointSQL, "complete", []any{string(scope.TenantID), string(scope.CascadeID), "1", string(scope.UserID), "1"}, -1, nil, false},
		{"missing checkpoint", readUserAnonymizePreferenceCheckpointSQL, "", []any{string(scope.TenantID), string(scope.CascadeID), "1", string(scope.UserID), "1"}, -1, nil, false},
		{"foreign checkpoint subject", readUserAnonymizePreferenceCheckpointSQL, "complete", []any{string(scope.TenantID), string(scope.CascadeID), "1", "plan-12000", "1"}, -1, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for range 3 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if test.prepare == "prefix" {
					if _, err := tx.Exec(ctx, `UPDATE identity_i18n.preference_updates SET locale=NULL,erased=true WHERE tenant_id='dense-history' AND subject_id='plan-dense' AND checkpoint<=3072`); err != nil {
						t.Fatal("prepare already-erased indexed prefix", err)
					}
				} else if test.prepare != "" {
					limit := 1
					if test.prepare == "complete" {
						limit = 8
					}
					if _, err := worker.stage(ctx, tx, scope, limit); err != nil {
						t.Fatal("prepare actual native progress", err)
					}
					if test.prepare == "drained" {
						progress, err := worker.lockProgress(ctx, tx, scope, admission)
						if err != nil {
							t.Fatal(err)
						}
						if progress, err = worker.eraseBatch(ctx, tx, scope, progress, 8); err != nil || progress.erasedThrough != 3 {
							t.Fatal("prepare actual final erased cursor without acknowledging", err)
						}
					}
				}
				start := time.Now()
				rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) "+test.sql, test.args...)
				if err != nil {
					t.Fatal("native typed query or plan failed", err)
				}
				var plan strings.Builder
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					plan.WriteString(line)
					plan.WriteByte('\n')
				}
				rows.Close()
				if rows.Err() != nil {
					t.Fatal(rows.Err())
				}
				if test.indexed {
					bound, ok := test.args[2].(string)
					if !ok || !preferencePlanUsesCheckpointRange(plan.String(), bound) {
						t.Fatal("payload traversal did not seek the exact subject checkpoint range", plan.String())
					}
				}
				if test.payloadScope != nil {
					var erased int
					if err := tx.QueryRow(ctx, `SELECT count(*) FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND erased`, test.payloadScope...).Scan(&erased); err != nil || erased != test.erased {
						t.Fatal("bounded erasure changed wrong membership or row count", erased, err)
					}
				}
				t.Logf("native args=%T/%v elapsed=%s\n%s", test.args, preferencePlanBindingTypes(test.args), time.Since(start), plan.String())
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Both installed indexes can provide the same ordered tenant/subject range.
// Require the condition on that scan, not merely an index name elsewhere.
func preferencePlanUsesCheckpointRange(plan, bound string) bool {
	var payloadIndex bool
	normalize := strings.NewReplacer("(", "", ")", "", "::numeric", "", "'", "")
	for _, line := range strings.Split(plan, "\n") {
		if strings.Contains(line, "Scan ") {
			payloadIndex = strings.Contains(line, "using preference_updates_live_payload_subject_idx on preference_updates") ||
				strings.Contains(line, "using preference_updates_tenant_id_subject_id_checkpoint_key on preference_updates")
		}
		if !payloadIndex || !strings.Contains(line, "Index Cond:") || !strings.Contains(line, "tenant_id") || !strings.Contains(line, "subject_id") {
			continue
		}
		// PostgreSQL can print the numeric domain's explicit cast.
		fields := strings.Fields(normalize.Replace(line))
		for i := 0; i+2 < len(fields); i++ {
			if fields[i] == "checkpoint" && fields[i+1] == ">" && fields[i+2] == bound {
				return true
			}
		}
	}
	return false
}

func preferencePlanBindingTypes(args []any) []string {
	result := make([]string, len(args))
	for i, arg := range args {
		switch arg.(type) {
		case string:
			result[i] = "string"
		case int:
			result[i] = "int"
		case int64:
			result[i] = "int64"
		case bool:
			result[i] = "bool"
		case time.Time:
			result[i] = "time.Time"
		case []byte:
			result[i] = "[]byte"
		default:
			result[i] = "unrecognized"
		}
	}
	return result
}
