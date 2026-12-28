//go:build integration

package postgres

import (
	"context"
	"slices"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// installPhoneResetComposingBase installs the native custody and the signup,
// password change and password reset output dispositions, as the reset
// completion custody test does.
func installPhoneResetComposingBase(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	installPasswordOutputCustody(t, ctx, pool)
	signupHistory, err := (UserAnonymizeSignupOutputMigrationSource{Version: 19, ValidationVersion: 20}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	changeHistory, err := (UserAnonymizePasswordChangeOutputMigrationSource{Version: 21, ValidationVersion: 22}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(signupHistory, changeHistory...) {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install original named output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	resetHistory, err := (UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 23, ValidationVersion: 24}).Load(ctx)
	if err != nil || len(resetHistory) != 2 {
		t.Fatal("load reset completion output extension", err)
	}
	for _, step := range resetHistory {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("extend installed signup and change output history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// From each of the four guard bodies known to precede it, the composing
// phone step writes the phone-widened body with the profile predicate it
// found: profile 2 from the reset or phone body, IN (2,4) from either
// declared body. Its validation step then validates the same shape, and
// declaration retention is ready exactly when the input was declared.
func TestPhoneResetComposingStepPreservesEachKnownBody(t *testing.T) {
	for _, tc := range []struct {
		name                string
		phoneFirst, declare bool
	}{
		{"reset", false, false}, {"reset declared", false, true}, {"phone", true, false}, {"phone declared", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool := lifecyclePositionDatabase(t)
			installPhoneResetComposingBase(t, ctx, pool)
			exec := func(sql, what string) {
				t.Helper()
				if _, err := pool.Raw().Exec(ctx, sql); err != nil {
					t.Fatal(what, err)
				}
			}
			phone, err := (UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if tc.phoneFirst {
				exec(phone[0].UpSQL(), "install the phone step first")
			}
			if tc.declare {
				counter, err := (CounterPreparationMigrationSource{Base: MigrationSource{}, Version: 30}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				declaration, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 31, ValidationVersion: 32}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range append(counter[len(counter)-1:], declaration...) {
					exec(step.UpSQL(), "install the declaration "+step.Name())
				}
			}
			exec(phone[0].UpSQL(), "run the composing phone step")
			exec(phone[1].UpSQL(), "validate the shape after the composing phone step")
			var body, shape string
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT p.prosrc,pg_catalog.pg_get_constraintdef(k.oid),k.convalidated
 FROM pg_catalog.pg_proc p, pg_catalog.pg_constraint k
 WHERE p.oid='identity.guard_password_reset_output_disposition()'::pg_catalog.regprocedure
 AND k.conrelid='identity.commands'::pg_catalog.regclass AND k.conname='identity_password_reset_output_disposition_shape'`).Scan(&body, &shape, &validated); err != nil {
				t.Fatal(err)
			}
			_, rest, _ := strings.Cut(resetCompletionOutputGuardBeforePurposeSQL+`OLD.purpose`+storedResetOutputPurposesSQL+resetCompletionOutputGuardAfterPurposeSQL, "AS $$")
			want, _, _ := strings.Cut(rest, "$$;")
			if tc.declare {
				want = strings.Replace(want, resetDeclarationOldGuard, resetDeclarationNewGuard, 1)
			}
			if body != want || !validated || strings.Contains(shape, "(preparation_profile = 2)") == tc.declare ||
				!strings.Contains(shape, phoneResetCompletionOutputPurpose) {
				t.Fatal("the composing phone step wrote the wrong guard or shape", tc.name, validated, shape)
			}
			ready := RequireResetCompletionDeclarationRetention(ctx, pool) == nil
			if ready != tc.declare {
				t.Fatal("declaration retention readiness changed across the phone step", tc.name, ready)
			}
		})
	}
}

// installPasswordOutputCustody installs the kernel prefix and the native
// password custody the password output dispositions guard, without any
// output disposition.
func installPasswordOutputCustody(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: privacy, Version: 12}
	registration := PasswordRegistrationMigrationSource{Base: credentials, Version: 13}
	preparation := PreparationMigrationSource{Base: registration, Version: 14}
	admission := AdmissionPreparationMigrationSource{Base: preparation, Version: 15}
	fence := UserAnonymizeFenceMigrationSource{Base: admission, Version: 16, ValidationVersion: 17}
	installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 18})

	// These are the native password owner's credential and replacement shapes
	// from password/postgres/migrations.go, including phone-reset's purpose
	// expansion. Importing that adapter would create a package cycle. Stored
	// bytes are opaque fixtures, not usable password or replay material.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA identity_password;
CREATE TABLE identity_password.credentials (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 version identity.version NOT NULL,
 algorithm text COLLATE "C" NOT NULL CHECK(algorithm IN ('argon2id','bcrypt')),
 encoded_hash text COLLATE "C" NOT NULL CHECK(octet_length(encoded_hash) BETWEEN 1 AND 16384),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id,credential_id) REFERENCES identity.credential_references(tenant_id,user_id,credential_id),
 CHECK(isfinite(created_at) AND created_at>='0001-01-01 00:00:00+00'::timestamptz AND created_at<'10000-01-01 00:00:00+00'::timestamptz),
 CHECK(isfinite(updated_at) AND updated_at>=created_at AND updated_at<'10000-01-01 00:00:00+00'::timestamptz)
);
CREATE TABLE identity_password.replacements (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose IN ('identity.password.change','identity.password.reset-complete','identity.phone.password-reset-complete')),
 user_id identity.directory_id NOT NULL,
 credential_id identity.directory_id NOT NULL,
 before_version identity.version NOT NULL,
 after_version identity.version NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(after_version=before_version+1)
);`); err != nil {
		t.Fatal("install native password custody", err)
	}
}

// TestPasswordOutputExemptionsConvergeInAnyOrder installs the password output
// dispositions (signup, change, reset, phone, in their fixed chain), the
// aborted password preparation exemption and the reset completion
// declaration in every order the chain allows, each on a fresh database, and
// requires one final schema: the preparation trigger's exemption arms are
// compared as a sorted set, so only their presence, not their order, counts.
func TestPasswordOutputExemptionsConvergeInAnyOrder(t *testing.T) {
	type feature struct {
		name  string
		steps func(context.Context) ([]migrations.Migration, error)
	}
	load := func(s migrations.Source) func(context.Context) ([]migrations.Migration, error) { return s.Load }
	features := map[string]feature{
		"A": {"aborted password preparation", load(UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 40, ExemptionVersion: 41})},
		"S": {"signup output", load(UserAnonymizeSignupOutputMigrationSource{Version: 19, ValidationVersion: 20})},
		"C": {"password change output", load(UserAnonymizePasswordChangeOutputMigrationSource{Version: 21, ValidationVersion: 22})},
		"R": {"password reset output", load(UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 23, ValidationVersion: 24})},
		"P": {"phone reset output", load(UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 25, ValidationVersion: 26})},
		"D": {"reset completion declaration", func(ctx context.Context) ([]migrations.Migration, error) {
			counter, err := (CounterPreparationMigrationSource{Base: MigrationSource{}, Version: 30}).Load(ctx)
			if err != nil {
				return nil, err
			}
			declaration, err := (UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 31, ValidationVersion: 32}).Load(ctx)
			return append(counter[len(counter)-1:], declaration...), err
		}},
	}
	before := func(order string, a, b byte) bool { return strings.IndexByte(order, a) < strings.IndexByte(order, b) }
	var orders []string
	var permute func(prefix, rest string)
	permute = func(prefix, rest string) {
		if rest == "" {
			if before(prefix, 'S', 'C') && before(prefix, 'C', 'R') && before(prefix, 'R', 'P') && before(prefix, 'R', 'D') {
				orders = append(orders, prefix)
			}
			return
		}
		for i := range rest {
			permute(prefix+rest[i:i+1], rest[:i]+rest[i+1:])
		}
	}
	permute("", "ASCRPD")
	digests := map[string][]string{}
	for _, order := range orders {
		ctx, pool := lifecyclePositionDatabase(t)
		installPasswordOutputCustody(t, ctx, pool)
		for _, key := range order {
			f := features[string(key)]
			steps, err := f.steps(ctx)
			if err != nil {
				t.Fatal(f.name, err)
			}
			for _, step := range steps {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("order", order, "could not install", f.name, step.Name(), err)
				}
			}
		}
		digest := passwordOutputSchemaDigest(t, ctx, pool)
		digests[digest] = append(digests[digest], order)
	}
	if len(digests) != 1 {
		var groups, first []string
		for digest, group := range digests {
			groups = append(groups, strings.Join(group, ","))
			lines := strings.Split(digest, "\n")
			if first == nil {
				first = lines
				continue
			}
			for _, line := range lines {
				if !slices.Contains(first, line) {
					t.Logf("only in %s: %s", group[0], line)
				}
			}
			for _, line := range first {
				if !slices.Contains(lines, line) {
					t.Logf("missing from %s: %s", group[0], line)
				}
			}
		}
		t.Fatalf("%d orders reached %d different schemas: %s", len(orders), len(digests), strings.Join(groups, " | "))
	}
	t.Logf("%d install orders converged on one schema", len(orders))
}

// passwordOutputSchemaDigest describes the identity schema's functions,
// constraints and triggers, with the preparation trigger's appended
// exemption arms replaced by a sorted list so arrival order is ignored.
func passwordOutputSchemaDigest(t *testing.T, ctx context.Context, pool *database.Pool) string {
	t.Helper()
	rows, err := pool.Raw().Query(ctx, `SELECT 'f '||p.proname||' '||pg_catalog.md5(p.prosrc)||' '||coalesce(array_to_string(p.proconfig,','),'')
 FROM pg_catalog.pg_proc p WHERE p.pronamespace='identity'::pg_catalog.regnamespace
UNION ALL SELECT 'c '||c.relname||' '||k.conname||' '||pg_catalog.pg_get_constraintdef(k.oid)||' '||k.convalidated
 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid WHERE c.relnamespace='identity'::pg_catalog.regnamespace
UNION ALL SELECT 't '||c.relname||' '||g.tgname||' '||pg_catalog.pg_get_triggerdef(g.oid)
 FROM pg_catalog.pg_trigger g JOIN pg_catalog.pg_class c ON c.oid=g.tgrelid
 WHERE c.relnamespace='identity'::pg_catalog.regnamespace AND NOT g.tgisinternal
ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var part string
		if err := rows.Scan(&part); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, sortedExemptionArms(part))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(parts, "\n")
}

// sortedExemptionArms rewrites a trigger definition's WHEN clause with its
// top-level AND conjuncts sorted, so the order exemptions were appended in
// does not count, while each conjunct's presence and text still do.
func sortedExemptionArms(definition string) string {
	at := strings.Index(definition, " WHEN ((")
	if at < 0 {
		return definition
	}
	open := at + len(" WHEN (")
	depth, end := 0, -1
	for i := open; i < len(definition); i++ {
		switch definition[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			end = i
			break
		}
	}
	if end < 0 {
		return definition
	}
	inner := definition[open+1 : end]
	var conjuncts []string
	depth, from := 0, 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 && strings.HasPrefix(inner[i:], " AND ") {
			conjuncts = append(conjuncts, inner[from:i])
			from = i + len(" AND ")
			i += len(" AND ") - 1
		}
	}
	conjuncts = append(conjuncts, inner[from:])
	slices.Sort(conjuncts)
	return definition[:open+1] + strings.Join(conjuncts, " AND ") + definition[end:]
}
