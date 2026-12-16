//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

func withPrivacySSOExportDatabase(t *testing.T, run func(context.Context, *pgx.Conn)) {
	t.Helper()
	ctx, db := newPrivacyWorkerSchemaDatabase(t)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	base := StatusMigrationSource{Base: MigrationSource{}, Version: 10}
	privacy := PrivacyExportJobMigrationSource{Base: PrivacyExportMigrationSource{Base: base, Version: 11}, Version: 12}
	fragments := PrivacyExportFragmentMigrationSource{Base: LifecyclePositionMigrationSource{Base: privacy, Version: 13}, Version: 14}
	accounts := AccountMigrationSource{Base: CredentialMigrationSource{Base: fragments, Version: 15}, Version: 16}
	runner, err := migrations.NewRunner(OAuthAccountPrivacyExportMigrationSource{Base: accounts, Version: 17}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual native account, tracking and encrypted fragment schemas", err)
	}
	connection, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.Raw(func(raw any) error {
		run(ctx, raw.(*stdlib.Conn).Conn())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

const privacySSOFixtureSubject = "AQEBAQEBAQEBAQEBAQEBAQ"

func seedPrivacySSOAccounts(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	_, err := conn.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES($1,$1,'active',1),('foreign',$1,'active',1);
 INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) VALUES($1,$1,10);
 WITH fixture(tenant_id,user_id,account_id,provider,linked) AS (VALUES
 ($1::text,$1::text,'account-a','sso.oidc.v1.'||repeat('a',64),true),
 ($1,$1,'account-b','sso.oauth2.v1.'||repeat('b',64),true),
 ($1,$1,'account-c','sso.saml.v1.'||repeat('c',64),true),
 ($1,$1,'account-d','sso.oidc.v1.'||repeat('d',64),true),
 ($1,$1,'account-unlinked','sso.oidc.v1.'||repeat('e',64),false),
 ('foreign',$1,'account-a','sso.oidc.v1.'||repeat('f',64),true))
 INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT tenant_id,user_id,account_id,provider,'https://private-issuer.example.test',account_id||'private-NameID',
 sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length('https://private-issuer.example.test')::text||':'||'https://private-issuer.example.test'||octet_length(account_id||'private-NameID')::text||':'||account_id||'private-NameID','UTF8')),1,1,linked FROM fixture;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,account_id,3,CASE WHEN account_id='account-d' THEN 'identity/oauth' ELSE 'sso' END,1,false FROM identity.accounts;
 INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,credential_id,credential_id FROM identity.credential_references;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES($1,$1,'second-sso',3,'sso',1,true),($1,$1,'extra-social',3,'identity/oauth',1,false);
 INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,$1,'second-sso','account-a');`, pgx.QueryExecModeSimpleProtocol, privacySSOFixtureSubject)
	if err != nil {
		t.Fatal("seed actual identity account ownership relations", err)
	}
}

// This exercises the actual borrowed Work, cut read and encrypted Stage against
// native schemas. Its invocation custody is the existing component fixture;
// it does not claim public request/proof admission or a completed M37 export.
func TestPrivacySSOAccountExportStagesOnlySameSubjectAtOriginalCut(t *testing.T) {
	withPrivacySSOExportDatabase(t, func(ctx context.Context, conn *pgx.Conn) {
		seedPrivacySSOAccounts(t, ctx, conn)
		for _, scenario := range []string{"portable", "data-only", "orphan", "mixed-owner", "private-provider", "changed-cut", "missing-cut", "empty"} {
			t.Run(scenario, func(t *testing.T) {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(ctx)
				var locked string
				if err := tx.QueryRow(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$1 FOR UPDATE`, privacySSOFixtureSubject).Scan(&locked); err != nil {
					t.Fatal("retain the original same-subject owner lock", err)
				}
				statement := ""
				switch scenario {
				case "orphan":
					statement = `DELETE FROM identity.account_credentials WHERE tenant_id=$1 AND account_id='account-b'`
				case "mixed-owner":
					statement = `INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,$1,'extra-social','account-a')`
				case "private-provider":
					statement = `UPDATE identity.accounts SET provider='private-organization/provider',subject_key=sha256(convert_to(
 octet_length('private-organization/provider')::text||':'||'private-organization/provider'||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8'))
 WHERE tenant_id=$1 AND account_id='account-b'`
				case "changed-cut":
					statement = `UPDATE identity.lifecycle_positions SET position=11 WHERE tenant_id=$1 AND user_id=$1`
				case "missing-cut":
					statement = `DELETE FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$1`
				case "empty":
					statement = `UPDATE identity.accounts SET linked=false WHERE tenant_id=$1 AND user_id=$1`
				}
				if statement != "" {
					if _, err := tx.Exec(ctx, statement, privacySSOFixtureSubject); err != nil {
						t.Fatal(err)
					}
				}
				w, cut := privacySSOAccountCutFixture(t)
				w.state.tx = tx
				if scenario == "data-only" {
					change := identity.AccountLinkChange{Mode: identity.AccountLinkExplicit,
						Account: identity.Account{ID: "data-only", TenantID: w.state.binding.TenantID, UserID: w.state.binding.UserID,
							Provider: "data-provider", Issuer: "https://data-only.example.test", Subject: "private-data-only-subject", Version: 1},
						ExpectedUserVersion: 1, ExpectedSocialLinkVersion: 1, ExpectedCredentialVersion: 1}
					state, now, err := lockAccountLinkState(ctx, w, change)
					if err != nil {
						t.Fatal("read the real same-Work data-only link predecessor", err)
					}
					mutation, err := identity.ApplyAccountLink(state, change, now)
					if err != nil || mutation.AddsCredential || mutation.CredentialVersion != 1 {
						t.Fatal("real data-only policy changed credential ownership", err)
					}
					if err := persistAccountLinkMutation(ctx, w, change, mutation); err != nil {
						t.Fatal("apply the real native data-only account writer", err)
					}
				}
				p := NewSSOAccountPrivacyExportContributor()
				position, err := p.CapturePrivacyExportCut(w.state.ctx, cut)
				if scenario == "missing-cut" {
					if err == nil || position != 0 {
						t.Fatal("missing tracking became a qualified empty cut")
					}
					return
				}
				if err != nil || position == 0 {
					t.Fatal("capture actual positive subject frontier", err)
				}
				binding := privacyOAuthAccountTestBinding()
				binding.ContributorID = "sso"
				cipher := fragmentCipherFixture(t)
				snapshot := sha256.Sum256([]byte("synthetic-original-sso-snapshot"))
				invocation := &privacyFragmentInvocation{access: cut, participant: p, binding: binding,
					job:    privacyFragmentJob{tenant: w.state.binding.TenantID, subject: w.state.binding.UserID, export: w.state.privacyAllocation.exportID, digest: snapshot},
					cipher: cipher, budget: &privacyFragmentBudget{bytes: 1 << 20, chunks: 4}, digest: sha256.New()}
				capture, err := p.CapturePrivacyExportFragment(w.state.ctx, PrivacyExportFragmentWork{state: invocation})
				if scenario != "portable" && scenario != "data-only" && scenario != "empty" {
					if err == nil || capture != (PrivacyExportFragmentCapture{}) || invocation.chunks != 0 {
						t.Fatal("unproved ownership or changed cut staged data or absence", capture, err)
					}
					return
				}
				if scenario == "empty" {
					if err != nil || capture.Classification != identity.PrivacyExportFragmentNotApplicable || invocation.chunks != 0 {
						t.Fatal("tracked complete empty partition was not authoritative absence", err)
					}
					return
				}
				if err != nil || capture.Classification != identity.PrivacyExportFragmentData || capture.Position != 10 || invocation.chunks != 1 {
					t.Fatal("native SSO fragment did not stage at the original tracked cut", capture, err)
				}
				var wire []byte
				if err := tx.QueryRow(ctx, `SELECT envelope FROM identity.privacy_export_fragments WHERE tenant_id=$1 AND user_id=$1 AND contributor_id='sso' AND ordinal=1`, privacySSOFixtureSubject).Scan(&wire); err != nil {
					t.Fatal("read actual encrypted stage", err)
				}
				content, err := cipher.open(ctx, snapshot, "sso", 1, wire)
				if err != nil {
					t.Fatal(err)
				}
				var records []map[string]string
				if err := json.Unmarshal(content, &records); err != nil || len(records) != 3 {
					t.Fatal("decode exact SSO portable rows", err)
				}
				for i, protocol := range []string{"oidc", "oauth2", "saml"} {
					if len(records[i]) != 2 || records[i]["id"] != "account-"+string(rune('a'+i)) || !strings.HasPrefix(records[i]["provider"], "sso."+protocol+".v1.") {
						t.Fatal("SSO portable row included another owner, subject or private metadata")
					}
				}
				for _, forbidden := range []string{"private", "NameID", "issuer", "credential", "createdAt", "account-d", "account-unlinked", "data-only", "data-provider"} {
					if strings.Contains(string(content), forbidden) {
						t.Fatal("private, social or unlinked account data escaped the portable allowlist")
					}
				}
			})
		}
	})
}

func TestPrivacySSOAccountExportQueryUsesBoundedAccountProbes(t *testing.T) {
	withPrivacySSOExportDatabase(t, func(ctx context.Context, conn *pgx.Conn) {
		const corpus = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=800 THEN 'hot' ELSE 'cold' END,'user-'||n::text,'active',1 FROM generate_series(1,1000)n;
 WITH fixture AS (
 SELECT tenant_id,user_id,'base-'||user_id AS account_id,true AS linked FROM identity.users
 UNION ALL SELECT 'hot','user-1','history-'||n::text,false FROM generate_series(1,6000)n
 UNION ALL SELECT 'hot','user-1','live-'||lpad(n::text,3,'0'),true FROM generate_series(1,100)n
 ) INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT tenant_id,user_id,account_id,'sso.oidc.v1.'||repeat('a',64),'issuer',account_id,
 sha256(convert_to(octet_length('sso.oidc.v1.'||repeat('a',64))::text||':'||'sso.oidc.v1.'||repeat('a',64)||octet_length('issuer')::text||':'||'issuer'||octet_length(account_id)::text||':'||account_id,'UTF8')),1,1,linked FROM fixture;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,account_id,3,'sso',1,false FROM identity.accounts;
 INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 SELECT tenant_id,user_id,credential_id,credential_id FROM identity.credential_references;
 ANALYZE identity.users; ANALYZE identity.accounts; ANALYZE identity.credential_references; ANALYZE identity.account_credentials;`
		if _, err := conn.Exec(ctx, corpus); err != nil {
			t.Fatal("seed analyzed retained-history/skew corpus", err)
		}
		var engine string
		if err := conn.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
			t.Fatal(err)
		}
		t.Logf("engine=%s; synthetic users=1000, accounts/associations=7100, hot users=800, dense retained history=6000; native Account/Credential schemas and covering association index; no production/concurrency claim", engine)
		for _, target := range []struct {
			tenant, user string
			count        int
		}{{"hot", "user-1", 101}, {"hot", "user-2", 1}, {"cold", "user-1000", 1}, {"hot", "absent", 0}, {"cold", "user-1", 0}} {
			args := []any{target.tenant, target.user, int16(identity.CredentialProvider), int32(101)}
			parameters, err := workParameters(privacySSOAccountProjectionSQL, args)
			if err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, parameters)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s; native args=%v OIDs=%v formats=%v", privacySSOAccountProjectionSQL, args, oids, formats)
			for sample := 0; sample < 4; sample++ {
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, conn.PgConn().ExecParams(ctx, privacySSOAccountProjectionSQL, values, oids, formats, nil))
				count := 0
				for rows.Next() {
					var row privacySSOAccountExportRow
					if err := rows.Scan(&row.id, &row.provider, &row.associations, &row.sso, &row.oauth, &row.unsupported); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					if !row.sso || row.oauth || row.unsupported || row.associations != 1 {
						rows.Close()
						t.Fatal("native query lost authoritative ownership")
					}
					count++
				}
				if err := rows.Err(); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				rows.Close()
				if count != target.count {
					t.Fatal("query returned wrong bounded partition", count, target.count)
				}
				if sample > 0 {
					t.Logf("tenant=%s user=%s returned=%d warm-client=%s", target.tenant, target.user, count, time.Since(started))
				}
			}
			rows := pgx.RowsFromResultReader(codecs, conn.PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+privacySSOAccountProjectionSQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("executed plan tenant=%s user=%s: %s", target.tenant, target.user, wire)
			if target.user == "user-1" && target.tenant == "hot" {
				var plan []struct {
					Plan privacySSOExportPlanNode `json:"Plan"`
				}
				if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
					t.Fatal("decode actual query plan", err)
				}
				var check func(privacySSOExportPlanNode)
				check = func(node privacySSOExportPlanNode) {
					if node.Relation != "" && node.Loops > 0 && (node.Node == "Seq Scan" || (node.Rows+node.Removed)*node.Loops > 1000) {
						t.Fatal("bounded export scanned retained subject or global history", node.Relation, node.Node)
					}
					for _, child := range node.Plans {
						check(child)
					}
				}
				check(plan[0].Plan)
			}
		}
	})
}

type privacySSOExportPlanNode struct {
	Node     string                     `json:"Node Type"`
	Relation string                     `json:"Relation Name"`
	Rows     float64                    `json:"Actual Rows"`
	Loops    float64                    `json:"Actual Loops"`
	Removed  float64                    `json:"Rows Removed by Filter"`
	Plans    []privacySSOExportPlanNode `json:"Plans"`
}
