//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The owner is deliberately codec-free: it recognizes exact native bindings
// and opaque bytes without encoding a recipient in either. Password's actual
// authentication and the complete consumer graph require their own proof.
func TestHistoricalPhoneResetInputSelectionNativeWindow(t *testing.T) {
	owner := &historicalPhoneSelectionOwner{entries: make(map[identity.CommandID]historicalPhoneSelectionEntry)}
	var originals []identity.CommandID
	f := historicalPhoneRetirementNativeDatabaseWithPrepare(t, func(f historicalPhoneRetirementNativeFixture) {
		owner.subject = f.scope.UserID
		owner.entries[f.original] = historicalPhoneSelectionEntry{binding: f.owner.expected, input: []byte("opaque original native phone input")}
		originals = append(originals, f.original)
		c := phonePreparationCoordinator(t, f.pool, false, owner)
		for i := range 7 {
			scope := RequestKeyScope{TenantID: f.scope.TenantID, ActorID: "native-selection-initiator", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
			key, err := identity.NewIdempotencyKey([]byte(fmt.Sprintf("historical-selection-original-%d", i)))
			if err != nil {
				t.Fatal(err)
			}
			intent, err := identity.NewRequestIntent(nil)
			if err != nil {
				t.Fatal(err)
			}
			binding, input, err := c.ResolvePreparedRequestKey(f.ctx, scope, key, intent, requestKeyCaller(scope), phoneResetRequestInputRegistration, owner)
			clear(input)
			if err != nil {
				t.Fatal("retain genuine native preparation before cutoff", err)
			}
			originals = append(originals, binding.Admission.CommandID)
		}
		foreignScope := RequestKeyScope{TenantID: "selection-foreign-tenant", ActorID: "native-selection-initiator", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
		foreignKey, err := identity.NewIdempotencyKey([]byte("historical-selection-foreign-tenant"))
		if err != nil {
			t.Fatal(err)
		}
		foreignIntent, err := identity.NewRequestIntent(nil)
		if err != nil {
			t.Fatal(err)
		}
		foreignBinding, foreignInput, err := c.ResolvePreparedRequestKey(f.ctx, foreignScope, foreignKey, foreignIntent, requestKeyCaller(foreignScope), phoneResetRequestInputRegistration, owner)
		clear(foreignInput)
		if err != nil {
			t.Fatal("retain another tenant's genuine original before cutoff", err)
		}
		foreignEntry := owner.entries[foreignBinding.Admission.CommandID]
		foreignEntry.matches = true
		owner.entries[foreignBinding.Admission.CommandID] = foreignEntry
		slices.SortFunc(originals, func(a, b identity.CommandID) int {
			return bytes.Compare(historicalPhoneSelectionKey(t, a), historicalPhoneSelectionKey(t, b))
		})
		// The first two inspected originals authenticate as Other. Only the
		// third belongs to this subject, independently of its initiating actor.
		entry := owner.entries[originals[2]]
		entry.matches = true
		owner.entries[originals[2]] = entry

		claimed := originals[4]
		var safe []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT safe_fields FROM identity.request_key_mappings WHERE command_id=$1`, historicalPhoneSelectionKey(t, claimed)).Scan(&safe); err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rollbackPreparation(tx) }()
		binding := owner.entries[claimed].binding
		request := claimRequest{commandID: claimed, tenant: f.scope.TenantID, purpose: phoneResetRequestOutputPurpose, canonical: bytes.Clone(binding.IntentDigest[:]), safeFields: safe}
		if disposition, err := lockCommandClaim(f.ctx, tx, request, c.keys); err != nil || disposition != claimNew {
			t.Fatal("reserve a genuine original through the native arbiter", disposition, err)
		}
		if _, err := reserveJournal(f.ctx, tx, request, claimNew, [16]byte{3}, time.Minute); err != nil {
			t.Fatal("retain the claimed original's native journal", err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	})
	c := phonePreparationCoordinator(t, f.pool, false, owner)
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	observe := func(c *Coordinator, after UserAnonymizePhoneResetRequestHistoricalInputCursor, limit int) (UserAnonymizePhoneResetRequestHistoricalInputPage, error) {
		t.Helper()
		tx := begin()
		defer func() { _ = rollbackPreparation(tx) }()
		return c.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, tx, f.scope, f.selection, after, limit, owner)
	}
	var zero UserAnonymizePhoneResetRequestHistoricalInputCursor
	if got, err := observe(c, zero, 2); err == nil || !historicalPhoneSelectionEmpty(got) {
		t.Fatal("missing selection index must fail without a page")
	}
	installHistoricalPhoneSelectionIndex(t, f)
	baseline := historicalPhoneSelectionSnapshot(t, f)
	owner.calls = nil
	first, err := observe(c, zero, 2)
	if err != nil || len(first.Originals) != 0 || !first.More || first.Held || reflect.DeepEqual(first.Next, zero) || len(owner.calls) != 2 {
		t.Fatal("Other-only window must be empty but resumable", err)
	}
	if !slices.Equal(owner.calls, originals[:2]) {
		t.Fatal("first window did not authenticate the bounded native key range")
	}
	if encoded, err := json.Marshal(first.Next); err == nil || len(encoded) != 0 {
		t.Fatal("opaque continuation became a serializable foreign-original locator")
	}
	rendered := fmt.Sprintf("%v %+v %#v", first.Next, first.Next, first.Next)
	for _, original := range originals {
		if strings.Contains(rendered, string(original)) || strings.Contains(rendered, fmt.Sprintf("%x", historicalPhoneSelectionKey(t, original))) {
			t.Fatal("opaque continuation formatting disclosed an original")
		}
	}
	second, err := observe(c, first.Next, 2)
	if err != nil || !slices.Equal(second.Originals, []identity.CommandID{originals[2]}) || !second.More || second.Held {
		t.Fatal("continuation returned foreign or skipped matching originals", err)
	}

	// Cursor reuse is rejected without returning any original, even when its
	// bytes came from a successful read rather than caller construction.
	for _, change := range []string{"subject", "generation", "namespace"} {
		t.Run("cursor-"+change, func(t *testing.T) {
			scope := f.scope
			selected := *c
			keys := *c.requestKeys
			switch change {
			case "subject":
				scope.UserID = "another-native-recipient"
			case "generation":
				scope.Generation++
			case "namespace":
				keys.Namespace = "another-native-namespace"
				selected.requestKeys = &keys
			}
			tx := begin()
			defer func() { _ = rollbackPreparation(tx) }()
			owner.calls = nil
			reads := 0
			traced := historicalPhoneSelectionTracingTx{Tx: tx, reads: &reads}
			got, err := selected.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, traced, scope, f.selection, first.Next, 2, owner)
			if err == nil || !historicalPhoneSelectionEmpty(got) || len(owner.calls) != 0 || reads != 0 {
				t.Fatal("opaque cursor crossed exact scope or namespace", err)
			}
		})
	}

	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}
	held := begin()
	// Missing storage cannot be consulted before the live hold decision.
	if _, err := held.Exec(f.ctx, `DROP INDEX identity.request_key_mappings_phone_reset_historical_input`); err != nil {
		t.Fatal(err)
	}
	owner.calls = nil
	reads := 0
	got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, historicalPhoneSelectionTracingTx{Tx: held, reads: &reads}, f.scope, f.selection, zero, 2, owner)
	if err != nil || !got.Held || got.More || len(got.Originals) != 0 || !reflect.DeepEqual(got.Next, zero) || reads != 0 || len(owner.calls) != 0 {
		t.Fatal("hold did not precede input SQL, configuration and matcher", err)
	}
	if err := held.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=3 WHERE tenant_id=$1 AND user_id=$2`, string(f.scope.TenantID), string(f.scope.UserID)); err != nil {
		t.Fatal(err)
	}

	owner.fail = originals[6]
	owner.calls = nil
	if got, err := observe(c, zero, 8); err == nil || !errors.As(err, new(identity.UnavailableError)) || !historicalPhoneSelectionEmpty(got) {
		t.Fatal("unknown native match must discard prior matching originals and continuation", err)
	}
	if !slices.Contains(owner.calls, originals[2]) || !slices.Contains(owner.calls, owner.fail) || slices.Contains(owner.calls, originals[4]) {
		t.Fatal("failed page did not authenticate a prior match, or inspected the claimed original")
	}
	owner.fail = ""
	if !reflect.DeepEqual(historicalPhoneSelectionSnapshot(t, f), baseline) {
		t.Fatal("discovery or failed page mutated native mappings, claims or pending cascade")
	}

	// Reconstruction consumes the continuation using fresh coordinator/owner
	// instances and transactions; it does not depend on a process-local map.
	restartedOwner := &historicalPhoneSelectionOwner{entries: owner.entries, subject: owner.subject}
	restarted := phonePreparationCoordinator(t, f.pool, false, restartedOwner)
	retry := begin()
	repeated, err := restarted.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(f.ctx, retry, f.scope, f.selection, first.Next, 2, restartedOwner)
	if err != nil || !reflect.DeepEqual(repeated, second) {
		t.Fatal("reconstructed owner could not resume the exact native window", err)
	}
	if err := retry.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	owner = restartedOwner
	var discovered []identity.CommandID
	cursor := zero
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber > len(originals) {
			t.Fatal("bounded discovery did not terminate")
		}
		page, err := observe(restarted, cursor, 2)
		if err != nil || page.Held {
			t.Fatal("read a fresh native page", err)
		}
		discovered = append(discovered, page.Originals...)
		if !page.More {
			break
		}
		if reflect.DeepEqual(page.Next, cursor) {
			t.Fatal("empty or populated page did not advance opaque continuation")
		}
		cursor = page.Next
	}
	if !slices.Equal(discovered, []identity.CommandID{originals[2]}) || !reflect.DeepEqual(historicalPhoneSelectionSnapshot(t, f), baseline) {
		t.Fatal("exhaustion disclosed another recipient or acknowledged the pending family")
	}

	retire := begin()
	if status, err := restarted.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(f.ctx, retire, f.scope, f.selection, originals[2], restartedOwner); err != nil || status != UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("separate exact retirement refused the authenticated original", err)
	}
	if err := retire.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	after := historicalPhoneSelectionSnapshot(t, f)
	for original := range baseline {
		if original != originals[2] && !bytes.Equal(after[original], baseline[original]) {
			t.Fatal("separate exact retirement changed foreign or already claimed custody")
		}
	}
	if bytes.Equal(after[originals[2]], baseline[originals[2]]) || !bytes.Equal(after["pending-cascade"], baseline["pending-cascade"]) {
		t.Fatal("exact retirement failed to change only its original, or acknowledged the family")
	}
	if got, err := observe(restarted, zero, 8); err != nil || len(got.Originals) != 0 || got.More || got.Held {
		t.Fatal("fresh post-commit observation retained the retired original", err)
	}
}

type historicalPhoneSelectionEntry struct {
	binding RequestKeyPreparationBinding
	input   []byte
	matches bool
}

type historicalPhoneSelectionOwner struct {
	legacyPhonePreparationParticipant
	entries map[identity.CommandID]historicalPhoneSelectionEntry
	subject identity.UserID
	fail    identity.CommandID
	calls   []identity.CommandID
}

func (o *historicalPhoneSelectionOwner) PrepareRequestKey(_ context.Context, binding RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	input := []byte(fmt.Sprintf("opaque native input number %d", len(o.entries)))
	o.entries[binding.Admission.CommandID] = historicalPhoneSelectionEntry{binding: binding, input: bytes.Clone(input)}
	return input, nil
}

func (o *historicalPhoneSelectionOwner) MatchPhonePasswordResetRequestKeySubject(_ context.Context, binding RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	original := binding.Admission.CommandID
	o.calls = append(o.calls, original)
	entry, exists := o.entries[original]
	if !exists || original == o.fail || entry.binding != binding || subject != o.subject || !bytes.Equal(input, entry.input) {
		return false, identity.UnavailableError{}
	}
	return entry.matches, nil
}

func historicalPhoneSelectionKey(t *testing.T, original identity.CommandID) []byte {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func installHistoricalPhoneSelectionIndex(t *testing.T, f historicalPhoneRetirementNativeFixture) {
	t.Helper()
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	registration := PasswordRegistrationMigrationSource{Base: privacy, Version: 12}
	preparation := PreparationMigrationSource{Base: registration, Version: 13}
	fence := UserAnonymizeFenceMigrationSource{Base: preparation, Version: 14, ValidationVersion: 15}
	cascades := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 16}
	keys := RequestKeyMigrationSource{Base: cascades, Version: 17}
	input := RequestKeyPreparationMigrationSource{Base: keys, Version: 18}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 19, ValidationVersion: 20}
	change := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 21}
	signup := UserAnonymizeSignupInputMigrationSource{Base: change, Version: 22}
	history, err := signup.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := (UserAnonymizePhoneResetRequestInputMigrationSource{Version: 23}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := (PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 24, ValidationVersion: 25}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, phone...)
	history = append(history, provenance...)
	cutoff := PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: historicalPhoneRetirementHistorySource(history), Version: 26}
	retirement := UserAnonymizePhoneResetRequestHistoricalInputRetirementMigrationSource{Base: cutoff, Version: 27, ValidationVersion: 28}
	steps, err := (UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource{Base: retirement, Version: 29}).Load(f.ctx)
	if err != nil || len(steps) == 0 {
		t.Fatal("load forward-only historical selection index", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[len(steps)-1].UpSQL()); err != nil {
		t.Fatal("install historical selection index outside a transaction", err)
	}
}

func historicalPhoneSelectionEmpty(page UserAnonymizePhoneResetRequestHistoricalInputPage) bool {
	var zero UserAnonymizePhoneResetRequestHistoricalInputCursor
	return len(page.Originals) == 0 && !page.More && !page.Held && reflect.DeepEqual(page.Next, zero)
}

type historicalPhoneSelectionTracingTx struct {
	pgx.Tx
	reads *int
}

func (tx historicalPhoneSelectionTracingTx) Query(ctx context.Context, query string, args ...any) (pgx.Rows, error) {
	if query == historicalPhoneResetInputPageSQL {
		*tx.reads++
	}
	return tx.Tx.Query(ctx, query, args...)
}

func (tx historicalPhoneSelectionTracingTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if query == historicalPhoneResetInputPageSQL || query == userAnonymizePhoneResetRequestHistoricalInputStorageSQL {
		*tx.reads++
	}
	return tx.Tx.QueryRow(ctx, query, args...)
}

func historicalPhoneSelectionSnapshot(t *testing.T, f historicalPhoneRetirementNativeFixture) map[identity.CommandID][]byte {
	t.Helper()
	out := make(map[identity.CommandID][]byte)
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT m.command_id,convert_to(jsonb_build_array(to_jsonb(m),to_jsonb(c),to_jsonb(j))::text,'UTF8')
 FROM identity.request_key_mappings m LEFT JOIN identity.identity_command_id_claims c USING(command_id)
 LEFT JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(m.tenant_id,m.route_id,m.command_id)
 WHERE m.namespace=$1`, f.coordinator.requestKeys.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var key, state []byte
		if err := rows.Scan(&key, &state); err != nil {
			t.Fatal(err)
		}
		out[identity.CommandID(base64.RawURLEncoding.EncodeToString(key))] = state
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var pending []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convert_to(to_jsonb(a)::text,'UTF8') FROM identity.user_anonymize_cascades a WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, string(f.scope.TenantID), string(f.scope.CascadeID)).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	out["pending-cascade"] = pending
	return out
}

func TestHistoricalPhoneResetInputSelectionBoundedPlan(t *testing.T) {
	f := historicalPhoneRetirementNativeDatabaseWithPrepare(t, func(f historicalPhoneRetirementNativeFixture) {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT m.namespace,CASE WHEN n%100=0 THEN 'selection-sparse' ELSE 'selection-dense' END,m.actor_id,m.actor_kind,m.method,
 CASE WHEN n<=6000 THEN m.route_id ELSE 'identity.unrelated' END,decode(lpad(to_hex(n),64,'0'),'hex'),decode('01'||lpad(to_hex(n),30,'0'),'hex'),
 m.fingerprint,m.fingerprint_key_version,m.safe_fields,CASE WHEN n<=6000 THEN m.request_preparation_identity END,
 CASE WHEN n<=6000 THEN m.request_preparation_ciphertext END FROM identity.request_key_mappings m CROSS JOIN generate_series(1,12000) n WHERE m.command_id=$1;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,route_id,fingerprint,fingerprint_key_version,safe_fields FROM identity.request_key_mappings
 WHERE command_id>=decode('01000000000000000000000000000001','hex') AND command_id<=decode('01000000000000000000000000001770','hex')
 AND get_byte(command_id,15)%3=0;
 -- Production-shaped density: 60000 mappings of other tenants and routes, so
 -- a command_id scan with a filter costs what it reads even when the heap is
 -- not all-visible and no index-only scan is available.
 INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT m.namespace,'unrelated-tenant-'||(n%50),m.actor_id,m.actor_kind,m.method,'identity.unrelated',decode(lpad(to_hex(n),64,'f'),'hex'),
 decode('02'||lpad(to_hex(n),30,'0'),'hex'),m.fingerprint,m.fingerprint_key_version,m.safe_fields
 FROM identity.request_key_mappings m CROSS JOIN generate_series(1,60000) n WHERE m.command_id=$1`, pgx.QueryExecModeSimpleProtocol, f.key); err != nil {
			t.Fatal("seed pre-cutoff historical input range and claimed neighbors", err)
		}
	})
	installHistoricalPhoneSelectionIndex(t, f)
	for _, query := range []string{`VACUUM (ANALYZE) identity.request_key_mappings`, `VACUUM (ANALYZE) identity.identity_command_id_claims`, `ANALYZE identity.request_key_namespaces`, `ANALYZE identity.commands`} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	var engine, indexes, columns string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('request_key_mappings','identity_command_id_claims','commands')),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('request_key_mappings','identity_command_id_claims','commands'))`).Scan(&engine, &indexes, &columns); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s indexes=%s columns=%s; 72001 native mappings; 6000 historical range inputs, 60 sparse and 5940 dense; 66000 unrelated mappings; every third low-byte original claimed", engine, indexes, columns)
	t.Log("New query incremental cost with no predecessor. Actual bytea/string/int bindings, one discarded warmup and three warm samples per normal/custom/generic plan. Setup, pool acquisition, cold cache, concurrent load, codec and full consumer operation are excluded; plans measure the raw bounded native range, not a production workload.")
	// A heap VACUUM could not mark all-visible makes the partial index pay heap
	// fetches like any other index. Each plan mode runs with and without
	// index-only scans, so the bound cannot depend on visibility-map state.
	for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
		for _, indexOnly := range []string{"on", "off"} {
			testHistoricalPhoneSelectionPlanMode(t, f, mode, indexOnly)
		}
	}
}

func testHistoricalPhoneSelectionPlanMode(t *testing.T, f historicalPhoneRetirementNativeFixture, mode, indexOnly string) {
	t.Helper()
	for _, tc := range []struct {
		name, tenant string
		after        []byte
	}{
		{"dense-start", "selection-dense", []byte{}},
		{"dense-deep", "selection-dense", historicalPhoneSelectionPlanKey(3000)},
		{"sparse", "selection-sparse", []byte{}},
		{"absent-tenant", "selection-absent", []byte{}},
		{"exhausted", "selection-dense", bytes.Repeat([]byte{0xff}, 16)},
	} {
		t.Run(mode+"/index-only-"+indexOnly+"/"+tc.name, func(t *testing.T) {
			for sample := range 4 {
				func() {
					tx, err := f.pool.Raw().Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = rollbackPreparation(tx) }()
					if _, err := tx.Exec(f.ctx, "SET LOCAL enable_indexonlyscan="+indexOnly+"; SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					args := []any{f.coordinator.requestKeys.Namespace, tc.tenant, tc.after, 17}
					plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, historicalPhoneResetInputPageSQL, args)
					// A cursor past every key has an empty range in any
					// command_id index; it must read nothing at all.
					if tc.name == "exhausted" && !historicalPhoneSelectionEmptyPlan(plan) || tc.name != "exhausted" && !historicalPhoneSelectionBoundedPlan(plan, 17) {
						t.Fatalf("raw historical range was not bounded by the installed partial index: %s", raw)
					}
					if sample != 0 {
						t.Logf("sample=%d SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", sample, historicalPhoneResetInputPageSQL, types, oids, elapsed, raw)
					}
				}()
			}
		})
	}
}

// historicalPhoneSelectionEmptyPlan accepts an exhausted page whose every
// scan is a command_id range index scan that read no row.
func historicalPhoneSelectionEmptyPlan(root phonePreparationRootPlanNode) bool {
	var visit func(phonePreparationRootPlanNode) bool
	visit = func(n phonePreparationRootPlanNode) bool {
		if n.Node == "Seq Scan" || n.Node == "Sort" || n.Node == "Bitmap Heap Scan" || n.Node == "Bitmap Index Scan" || n.Rows+n.Removed+n.Rechecked != 0 {
			return false
		}
		if n.Relation == "request_key_mappings" && (n.Node != "Index Scan" && n.Node != "Index Only Scan" || !strings.Contains(n.Condition, "command_id >")) {
			return false
		}
		for _, child := range n.Plans {
			if !visit(child) {
				return false
			}
		}
		return true
	}
	return visit(root) && root.SharedHits+root.SharedReads <= 16
}

func historicalPhoneSelectionPlanKey(n uint64) []byte {
	var key [16]byte
	key[0] = 1
	binary.BigEndian.PutUint64(key[8:], n)
	return key[:]
}

func historicalPhoneSelectionBoundedPlan(root phonePreparationRootPlanNode, limit float64) bool {
	var rangeIndex, boundedLimit bool
	var visit func(phonePreparationRootPlanNode) bool
	visit = func(n phonePreparationRootPlanNode) bool {
		if n.Node == "Limit" && n.Rows <= limit && n.Loops <= 1 {
			boundedLimit = true
		}
		if n.Node == "Seq Scan" || n.Node == "Sort" || n.Node == "Bitmap Heap Scan" || n.Node == "Bitmap Index Scan" {
			return false
		}
		if n.Relation == "request_key_mappings" {
			if n.Index != "request_key_mappings_phone_reset_historical_input" || (n.Node != "Index Scan" && n.Node != "Index Only Scan") ||
				!strings.Contains(n.Condition, "namespace") || !strings.Contains(n.Condition, "tenant_id") || !strings.Contains(n.Condition, "command_id >") ||
				n.Rows+n.Removed+n.Rechecked > limit || n.Loops > 1 {
				return false
			}
			rangeIndex = true
		}
		if n.Relation == "identity_command_id_claims" || n.Relation == "commands" {
			if n.Node != "Index Scan" && n.Node != "Index Only Scan" || !strings.Contains(n.Condition, "command_id") || n.Rows+n.Removed+n.Rechecked > 1 || n.Loops > limit {
				return false
			}
		}
		for _, child := range n.Plans {
			if !visit(child) {
				return false
			}
		}
		return true
	}
	return visit(root) && rangeIndex && boundedLimit && root.SharedHits+root.SharedReads <= 256
}
