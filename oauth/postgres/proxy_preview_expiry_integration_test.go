//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// proxyPreviewExpiryRetired installs the clock lead and the retirement shape,
// either through the lead retirement or through the plain retirement that the
// clock lead then swaps.
func proxyPreviewExpiryRetired(t *testing.T, ctx context.Context, db *pgx.Conn, plain bool) {
	t.Helper()
	if plain {
		retirement := proxyPreviewLoad(t, ctx, ProxyRetirementMigrationSource{Schema: "oauth_rp", Version: 102, Kind: kernel.OAuthProxyRetirePreview})
		proxyPreviewApply(t, ctx, db, retirement)
		proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 110}))
		return
	}
	proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102}))
	proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 105}))
}

func proxyPreviewSQLState(err error, code string) bool {
	var failure *pgconn.PgError
	return errors.As(err, &failure) && failure.Code == code
}

// TestProxyPreviewExpiryMigration extends the retirement clock-lead check of a
// populated table with the expired version 4, for the lead and the plain
// retirement histories, in three rerunnable stages. Afterwards version 4 needs
// an erased proof and an expiry stamp no more than the lead before expires_at,
// every other version keeps expired_at NULL, readiness sees the branch, and
// the clock-lead and lead retirement histories rerun without changes.
func TestProxyPreviewExpiryMigration(t *testing.T) {
	for _, plain := range []bool{false, true} {
		name := "lead_retirement"
		if plain {
			name = "plain_retirement"
		}
		t.Run(name, func(t *testing.T) {
			issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
			ctx, db := proxyPreviewLeadRetirementBase(t, issued)
			proxyPreviewExpiryRetired(t, ctx, db, plain)
			before, checksBefore := proxyPreviewRows(t, ctx, db), proxyPreviewChecks(t, ctx, db)
			expiry := proxyPreviewLoad(t, ctx, ProxyPreviewExpiryMigrationSource{Schema: "oauth_rp", Version: 120})
			if len(expiry) != 3 {
				t.Fatal("expiry is not three stages")
			}
			for i, m := range expiry {
				if m.Version() != migrations.Version(120+i) || m.DownSQL() != "" {
					t.Fatal("stage lost its allocation", m.Name())
				}
				proxyPreviewApply(t, ctx, db, []migrations.Migration{m, m})
				checks := proxyPreviewChecks(t, ctx, db)
				switch i {
				case 0:
					if !strings.HasPrefix(checks[proxyPreviewExpiryShape], "false ") || checks[proxyPreviewClockLeadShape] != checksBefore[proxyPreviewClockLeadShape] {
						t.Fatal("expand did not add the replacement NOT VALID beside the clock lead", checks)
					}
				case 1:
					if !strings.HasPrefix(checks[proxyPreviewExpiryShape], "true ") || checks[proxyPreviewClockLeadShape] != checksBefore[proxyPreviewClockLeadShape] {
						t.Fatal("validate did not validate the replacement beside the clock lead", checks)
					}
				}
			}
			var rows string
			if err := db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(t) - 'retirement_source_command_id' - 'retirement_source_version' - 'retired_at' - 'expired_at' ORDER BY flow_id)::text FROM oauth_rp.proxy_preview_bindings t`).Scan(&rows); err != nil || rows != before {
				t.Fatal("expiry rewrote installed rows", err)
			}
			final := proxyPreviewChecks(t, ctx, db)
			lead := final[proxyPreviewClockLeadShape]
			if _, left := final[proxyPreviewExpiryShape]; left || !strings.HasPrefix(lead, "true ") || !strings.Contains(lead, "expired_at") || !strings.Contains(lead, "retired_at") {
				t.Fatal("final check is not the validated clock-lead check with retirement and expiry", final)
			}
			var ready bool
			if err := db.QueryRow(ctx, ProxyPreviewExpiryStorageSQL, "oauth_rp").Scan(&ready); err != nil || !ready {
				t.Fatal("readiness did not see the expired branch", err)
			}
			expire := `UPDATE oauth_rp.proxy_preview_bindings SET version=4,proof_ciphertext=NULL,expired_at=$2 WHERE flow_id=$1`
			if _, err := db.Exec(ctx, expire, "preview-10", issued.Add(5*time.Minute-identity.MaximumStampLead-3*time.Second)); !proxyPreviewRefused(err) {
				t.Fatal("expiry stamped beyond the lead before expires_at admitted", err)
			}
			if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=4,expired_at=$2 WHERE flow_id=$1`, "preview-10", issued.Add(6*time.Minute)); !proxyPreviewRefused(err) {
				t.Fatal("expiry kept the sealed proof", err)
			}
			if _, err := db.Exec(ctx, `UPDATE oauth_rp.proxy_preview_bindings SET expired_at=$2 WHERE flow_id=$1`, "preview-10", issued.Add(6*time.Minute)); !proxyPreviewRefused(err) {
				t.Fatal("an open binding took an expiry stamp", err)
			}
			if _, err := db.Exec(ctx, expire, "preview-10", issued.Add(5*time.Minute-2*time.Second)); err != nil {
				t.Fatal("expiry within the lead refused", err)
			}
			// Retirement enabled later, and the clock lead, find their own
			// check already present and change nothing; version 4 stays.
			checks := proxyPreviewChecks(t, ctx, db)
			proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 130}))
			proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 140}))
			proxyPreviewApply(t, ctx, db, expiry)
			after := proxyPreviewChecks(t, ctx, db)
			if after[proxyPreviewClockLeadShape] != checks[proxyPreviewClockLeadShape] || len(after) != len(checks) {
				t.Fatal("a later retirement, clock lead or expiry rerun changed the check", after)
			}
			var expired bool
			if err := db.QueryRow(ctx, `SELECT version=4 AND proof_ciphertext IS NULL AND expired_at IS NOT NULL FROM oauth_rp.proxy_preview_bindings WHERE flow_id='preview-10'`).Scan(&expired); err != nil || !expired {
				t.Fatal("the expired binding did not survive the reruns", err)
			}
		})
	}
}

// TestProxyPreviewExpiryRefusesAClockLeadWithoutRetirement refuses to extend a
// clock-lead check that lacks retirement, and a foreign same-named check.
func TestProxyPreviewExpiryRefusesAClockLeadWithoutRetirement(t *testing.T) {
	issued := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	ctx, db := proxyPreviewLeadRetirementBase(t, issued)
	proxyPreviewApply(t, ctx, db, proxyPreviewLoad(t, ctx, ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 102}))
	expiry := proxyPreviewLoad(t, ctx, ProxyPreviewExpiryMigrationSource{Schema: "oauth_rp", Version: 120})
	if _, err := db.Exec(ctx, expiry[0].UpSQL()); !proxyPreviewSQLState(err, "55000") {
		t.Fatal("expiry extended a clock lead without retirement", err)
	}
	if _, err := db.Exec(ctx, `COMMENT ON CONSTRAINT `+proxyPreviewClockLeadShape+` ON oauth_rp.proxy_preview_bindings IS 'foreign'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, expiry[0].UpSQL()); !proxyPreviewSQLState(err, "55000") {
		t.Fatal("expiry adopted a foreign clock-lead check", err)
	}
}

// proxyPreviewExpirySweepFixture installs the kernel journal, the preview
// table through expiry and three sealed bindings that expired a month ago:
// one abandoned, one whose callback journal is terminal (a refused handoff)
// and one whose callback claim is still pending.
func proxyPreviewExpirySweepFixture(t *testing.T) (oauthAnonymizationFixture, *ProxyPreviewService, map[string][]byte) {
	t.Helper()
	f := newOAuthAnonymizationFixture(t)
	for _, source := range []migrations.Source{ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 300},
		ProxyPreviewClockLeadMigrationSource{Schema: "oauth_rp", Version: 301}, ProxyPreviewLeadRetirementMigrationSource{Schema: "oauth_rp", Version: 304},
		ProxyPreviewExpiryMigrationSource{Schema: "oauth_rp", Version: 307}} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if _, err := f.db.Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install preview history", step.Version(), err)
			}
		}
	}
	envelopes, production, original := proxyBindingFixture(t)
	issued := production.IssuedAt.Truncate(time.Second)
	callbacks := map[string][]byte{}
	origin, err := base64.RawURLEncoding.Strict().DecodeString(string(production.OriginCommand))
	if err != nil {
		t.Fatal(err)
	}
	for i, tenant := range []string{"tenant-abandoned", "tenant-refused", "tenant-pending"} {
		evidence := original.Evidence
		evidence.TenantID = identity.TenantID(tenant)
		evidence.IssuedAt, evidence.ExpiresAt = issued, issued.Add(5*time.Minute)
		callback := bytes.Repeat([]byte{byte(40 + i)}, 16)
		locator := proxyPreviewBindingLocator{Tenant: identity.TenantID(tenant), Flow: production.Transaction, OriginCommand: production.OriginCommand,
			CallbackCommand: identity.CommandID(base64.RawURLEncoding.EncodeToString(callback)), IssuedAt: issued, ExpiresAt: issued.Add(3 * time.Minute)}
		wire, _, err := sealProxyPreviewBinding(f.ctx, envelopes, "binding-v1", locator, proxyPreviewBinding{Evidence: evidence,
			PreAuthDigest: sha256.Sum256([]byte("browser")), GlobalVersion: 1, TenantVersion: 1})
		if err != nil {
			t.Fatal("seal expired preview binding", err)
		}
		if _, err := f.db.Exec(f.ctx, `INSERT INTO oauth_rp.proxy_preview_bindings(tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,binding_ciphertext,proof_ciphertext,version)
 VALUES($1,$2,$3,$4,$5,$6,$7,decode('09','hex'),1)`, tenant, string(production.Transaction), origin, callback, issued, issued.Add(3*time.Minute), wire); err != nil {
			t.Fatal("seed expired preview binding", err)
		}
		callbacks[tenant] = callback
	}
	service := &ProxyPreviewService{signin: &SigninCompletionService{start: &SigninService{pool: f.pool, envelopes: envelopes,
		config: SigninServiceConfig{Schema: "oauth_rp", MaximumDuration: 5 * time.Second}}}}
	return f, service, callbacks
}

// TestProxyPreviewExpirySweepErasesOnlyFinishedExpiredBindings erases the
// abandoned and the refused expired binding, skips the one whose callback
// claim is pending, pages by its watermark and leaves settled and unexpired
// bindings alone. Retirement discovery then treats an expired binding as
// nothing to retire, without a fault.
func TestProxyPreviewExpirySweepErasesOnlyFinishedExpiredBindings(t *testing.T) {
	f, service, callbacks := proxyPreviewExpirySweepFixture(t)
	for tenant, state := range map[string]string{"tenant-refused": "aborted", "tenant-pending": "pending"} {
		if _, err := f.db.Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.oauth.callback',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, callbacks[tenant], tenant); err != nil {
			t.Fatal("claim the callback command", err)
		}
		journal := `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.oauth.callback')`
		if state == "aborted" {
			journal = `INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,$2,'identity.oauth.callback','aborted',1,1,decode(repeat('0a',16),'hex'),'2026-11-27T12:02:00Z','2026-11-27T12:01:00Z','2026-11-27T12:01:00Z','2026-11-27T12:01:30Z',1,'denied',decode('01','hex'),'2026-11-27T12:01:30Z')`
		}
		if _, err := f.db.Exec(f.ctx, journal, callbacks[tenant], tenant); err != nil {
			t.Fatal("journal the callback command", err)
		}
	}
	// A binding that no longer opens, expiring first, must not stall the
	// sweep: it is erased like any other.
	if _, err := f.db.Exec(f.ctx, `INSERT INTO oauth_rp.proxy_preview_bindings(tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,binding_ciphertext,proof_ciphertext,version)
 VALUES('tenant-corrupt','CQkJCQkJCQkJCQkJCQkJCQ',decode(repeat('0b',16),'hex'),decode(repeat('0c',16),'hex'),'2026-11-27T11:00:00Z','2026-11-27T11:03:00Z',decode('ff','hex'),decode('09','hex'),1)`); err != nil {
		t.Fatal("seed an unopenable expired binding", err)
	}
	// A settled and an unexpired binding are never candidates.
	if _, err := f.db.Exec(f.ctx, `INSERT INTO oauth_rp.proxy_preview_bindings(tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,binding_ciphertext,proof_ciphertext,version,settled_at)
 VALUES('tenant-settled','BQUFBQUFBQUFBQUFBQUFBQ',decode(repeat('05',16),'hex'),decode(repeat('06',16),'hex'),'2026-11-27T12:00:00Z','2026-11-27T12:03:00Z',decode('08','hex'),NULL,2,'2026-11-27T12:01:00Z'),
 ('tenant-open','BwcHBwcHBwcHBwcHBwcHBw',decode(repeat('07',16),'hex'),decode(repeat('08',16),'hex'),date_trunc('second',clock_timestamp()),date_trunc('second',clock_timestamp())+interval '4 minutes',decode('08','hex'),decode('09','hex'),1,NULL)`); err != nil {
		t.Fatal("seed settled and open bindings", err)
	}
	state := func() string {
		t.Helper()
		var out string
		if err := f.db.QueryRow(f.ctx, `SELECT string_agg(tenant_id||':'||version||':'||(proof_ciphertext IS NULL)::text||':'||(expired_at IS NOT NULL)::text,',' ORDER BY tenant_id) FROM oauth_rp.proxy_preview_bindings`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	first, cursor, err := service.EraseExpiredBindings(f.ctx, 1, "")
	if err != nil || first != 1 || cursor == "" {
		t.Fatal("the first page did not erase one binding and return a cursor", first, cursor, err)
	}
	total := first
	for cursor != "" {
		var n int
		n, cursor, err = service.EraseExpiredBindings(f.ctx, 1, cursor)
		if err != nil {
			t.Fatal("a later page failed", err)
		}
		total += n
	}
	want := "tenant-abandoned:4:true:true,tenant-corrupt:4:true:true,tenant-open:1:false:false,tenant-pending:1:false:false,tenant-refused:4:true:true,tenant-settled:2:true:false"
	if got := state(); total != 3 || got != want {
		t.Fatal("the sweep did not erase exactly the finished expired bindings", total, got)
	}
	if again, next, err := service.EraseExpiredBindings(f.ctx, 100, ""); err != nil || again != 0 || next != "" || state() != want {
		t.Fatal("a repeated sweep changed anything", again, next, err)
	}
	if _, _, err := service.EraseExpiredBindings(f.ctx, 1, "expires=x&flow=y&tenant=z"); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a forged cursor was accepted", err)
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, _, err := service.EraseExpiredBindings(cancelled, 1, ""); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled sweep was not the caller's cause", err)
	}
	// Retirement discovery reads the expired version-4 row and treats it as
	// nothing to retire, without a fault.
	discovery := proxyRetirementDiscovery{pool: f.pool, preview: "preview-a", envelopes: service.signin.start.envelopes,
		statement: previewRetirementDiscoverySQL("oauth_rp.proxy_preview_bindings")}
	disable := ProviderAuthorityChange{Key: ProviderAuthorityKey{TenantID: "tenant-abandoned"}}
	rows, err := discovery.readRows(f.ctx, ProxyRetirementDiscoveryRequest{Disable: disable}, 10)
	if err != nil || len(rows) != 1 || rows[0].version != "4" || rows[0].binding != nil {
		t.Fatal("retirement discovery did not read the expired binding without its ciphertext", err, len(rows))
	}
	if target, matched, err := discovery.match(f.ctx, disable, identity.PreAuthTransactionID(rows[0].flow), &rows[0]); err != nil || matched || target != (ProxyRetirementOrigin{}) {
		t.Fatal("retirement discovery faulted or matched an expired binding", err)
	}
	// The global-compromise preview listing pages over the expired binding
	// without a fault and offers nothing to retire.
	global := proxyGlobalOrigin{kind: kernel.OAuthProxyRetirePreview, pair: &ProxyGlobalCompromisePair{
		production: &ProxyStartService{forward: &ProxyForwardService{}}, preview: service,
		primary: &ProxyProductionAuthority{tenant: "tenant-abandoned"}}}
	page, err := global.list(f.ctx, "", 10)
	if err != nil || page.Scanned != 1 || len(page.Origins) != 0 || page.NextAfterFlowID != "" {
		t.Fatal("the global preview listing faulted or offered an expired binding", err, page.Scanned, len(page.Origins))
	}
}
