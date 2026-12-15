package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionResidueUsesOnlyExactScopedExistence(t *testing.T) {
	for _, remaining := range []bool{false, true} {
		t.Run(map[bool]string{false: "drained", true: "remaining"}[remaining], func(t *testing.T) {
			reader := &sessionResidualReader{residue: remaining}
			got, err := hasAnonymizedSessionResidue(t.Context(), reader, sessionResidualConfig(), sessionResidualScope())
			if err != nil || got != remaining {
				t.Fatal("residual existence result changed", got, err)
			}
			if len(reader.residualQueries) != 1 || !reflect.DeepEqual(reader.residualArgs, []any{"residual-tenant", "residual-subject"}) {
				t.Fatal("residual read must be one exact tenant/subject scalar query")
			}
			query := strings.Join(strings.Fields(reader.residualQueries[0]), " ")
			for _, predicate := range []string{
				`COALESCE((SELECT true FROM "session_store"."sessions" WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id LIMIT 1), false)`,
				`EXISTS (SELECT 1 FROM "session_store"."session_account_members" WHERE tenant_id=$1 AND user_id=$2)`,
				`COALESCE((SELECT true FROM "session_store"."last_login_methods" WHERE tenant_id=$1 AND user_id=$2 ORDER BY namespace LIMIT 1), false)`,
				`EXISTS (SELECT 1 FROM "session_store"."session_updates" WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)`,
				`EXISTS (SELECT 1 FROM "session_store"."session_rotations" WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)`,
				`EXISTS (SELECT 1 FROM "session_store"."organization_selections" WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL)`,
				`EXISTS (SELECT 1 FROM "session_store"."sso_recovery_sessions" WHERE tenant_id=$1 AND recipient_id=$2 AND record IS NOT NULL)`,
				`EXISTS (SELECT 1 FROM "session_store"."preauth_transactions" WHERE tenant_id=$1 AND record IS NOT NULL AND "session_store"."sso_preauth_recipient_id"(record) IS NOT NULL AND "session_store"."sso_preauth_recipient_id"(record) COLLATE "C"=$2)`,
			} {
				if !strings.Contains(query, predicate) {
					t.Error("missing exact indexed residual predicate", predicate)
				}
			}
			if strings.Count(query, "EXISTS (") != 6 || strings.Count(query, "LIMIT 1") != 2 || strings.Contains(query, "state=") || strings.Contains(query, "COUNT(") || strings.Contains(query, "FOR UPDATE") {
				t.Fatal("residual read filtered credential states, counted history, or acquired additional locks")
			}
			if len(reader.readiness) != 7 {
				t.Fatal("residual read omitted selected physical history readiness")
			}
		})
	}
}

func TestAnonymizedSessionResidueRejectsUnavailableSelectedHistory(t *testing.T) {
	for _, selected := range []string{
		"session_account_members", "session_updates", "session_rotations", "retired_tokens",
		"organization_selections", "sso_recovery_sessions", "preauth_transactions",
	} {
		t.Run(selected, func(t *testing.T) {
			reader := &sessionResidualReader{missing: selected}
			remaining, err := hasAnonymizedSessionResidue(t.Context(), reader, sessionResidualConfig(), sessionResidualScope())
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok || remaining {
				t.Fatal("missing selected storage was treated as drained", remaining, err)
			}
			if len(reader.residualQueries) != 0 {
				t.Fatal("residual history was queried before physical selection was established")
			}
		})
	}
}

func TestAnonymizedSessionResidueRedactsReadFailure(t *testing.T) {
	for _, cause := range []error{errors.New("private residual payload"), pgx.ErrNoRows} {
		reader := &sessionResidualReader{residualErr: cause}
		remaining, err := hasAnonymizedSessionResidue(t.Context(), reader, sessionResidualConfig(), sessionResidualScope())
		if _, ok := errors.AsType[identity.UnavailableError](err); !ok || remaining {
			t.Fatal("failed scalar existence query became a successful drain", remaining, err)
		}
		if strings.Contains(err.Error(), "private") {
			t.Fatal("storage failure disclosed private diagnostic material")
		}
	}
}

func TestAnonymizedSessionResidueCannotSucceedAfterCancellation(t *testing.T) {
	for _, cancelDuringRead := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		reader := &sessionResidualReader{}
		if cancelDuringRead {
			reader.afterResidual = cancel
		} else {
			cancel()
		}
		remaining, err := hasAnonymizedSessionResidue(ctx, reader, sessionResidualConfig(), sessionResidualScope())
		cancel()
		if _, ok := errors.AsType[identity.CancelledError](err); !ok || remaining {
			t.Fatal("cancellation was reported as a successful drain", remaining, err)
		}
	}
}

func TestAnonymizedSessionResidueValidatesAndBoundsReadConfiguration(t *testing.T) {
	for _, config := range []Config{
		{}, {Schema: "public", MaximumDuration: time.Second}, {Schema: "identity", MaximumDuration: time.Second},
		{Schema: "session_store", MaximumDuration: 0}, {Schema: "session_store", MaximumDuration: time.Minute + time.Nanosecond},
	} {
		reader := &sessionResidualReader{}
		remaining, err := hasAnonymizedSessionResidue(t.Context(), reader, config, sessionResidualScope())
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || remaining || reader.calls != 0 {
			t.Fatal("invalid residual configuration reached storage", remaining, err)
		}
	}
	reader := &sessionResidualReader{}
	if remaining, err := hasAnonymizedSessionResidue(nil, reader, sessionResidualConfig(), sessionResidualScope()); err == nil || remaining || reader.calls != 0 {
		t.Fatal("nil residual context reached storage", err)
	}
	if remaining, err := hasAnonymizedSessionResidue(t.Context(), nil, sessionResidualConfig(), sessionResidualScope()); err == nil || remaining {
		t.Fatal("nil residual reader admitted", err)
	}
	reader = &sessionResidualReader{}
	if _, err := hasAnonymizedSessionResidue(t.Context(), reader, sessionResidualConfig(), sessionResidualScope()); err != nil || !reader.bounded {
		t.Fatal("residual history read did not retain the finite configured budget", err)
	}
}

func sessionResidualConfig() Config {
	return Config{Schema: "session_store", MaximumDuration: time.Second}
}

func sessionResidualScope() kernel.UserAnonymizeCascadeScope {
	return kernel.UserAnonymizeCascadeScope{TenantID: "residual-tenant", UserID: "residual-subject", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
}

type sessionResidualReader struct {
	residue         bool
	missing         string
	residualErr     error
	afterResidual   func()
	calls           int
	bounded         bool
	readiness       []string
	residualQueries []string
	residualArgs    []any
}

func (r *sessionResidualReader) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	r.calls++
	deadline, bounded := ctx.Deadline()
	r.bounded = bounded && time.Until(deadline) <= time.Second
	if query == bearerAliasInstalledSQL {
		return sessionResidualRow{value: false}
	}
	if !strings.Contains(query, "pg_catalog") {
		r.residualQueries = append(r.residualQueries, query)
		r.residualArgs = append([]any(nil), args...)
		return sessionResidualRow{value: r.residue, err: r.residualErr, after: r.afterResidual}
	}
	selected := ""
	switch query {
	case accountMemberSweepIndexReadySQL:
		selected = "session_account_members"
	case snapshotSweepStorageSQL:
		for _, table := range []string{"session_updates", "session_rotations", "organization_selections", "sso_recovery_sessions"} {
			if args[1] == `"session_store"."`+table+`"` {
				selected = table
			}
		}
	case rotationSnapshotPredecessorReadySQL:
		selected = "retired_tokens"
	case ssoPreAuthSweepStorageSQL:
		selected = "preauth_transactions"
	}
	if selected == "" {
		return sessionResidualRow{err: errors.New("unexpected residual storage prerequisite")}
	}
	r.readiness = append(r.readiness, selected)
	return sessionResidualRow{value: selected != r.missing}
}

type sessionResidualRow struct {
	value bool
	err   error
	after func()
}

func (r sessionResidualRow) Scan(destinations ...any) error {
	if r.after != nil {
		r.after()
	}
	if r.err != nil {
		return r.err
	}
	if len(destinations) != 1 {
		return errors.New("residual projection must remain one boolean")
	}
	destination, ok := destinations[0].(*bool)
	if !ok {
		return errors.New("residual projection must remain boolean")
	}
	*destination = r.value
	return nil
}
