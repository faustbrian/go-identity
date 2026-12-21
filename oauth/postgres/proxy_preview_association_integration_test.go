//go:build integration

package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestProxyPreviewAssociationCommitsOnlyWithSelectedSession(t *testing.T) {
	for _, mode := range []string{"selected", "default", "rollback", "foreign_browser"} {
		t.Run(mode, func(t *testing.T) {
			production, preview, request, _, _ := newProxyPreviewProviderAuthorityHandoff(t, func(_ *proxyStartIntegration, p *proxyPreviewSessionFixture, authority *ProviderAuthority) {
				if mode != "default" {
					history, err := (ProxyPreviewAssociationMigrationSource{Schema: p.completion.start.config.Schema, Version: 80}).Load(p.ctx)
					if err != nil || len(history) != 1 {
						t.Fatal("load the selected association history", err)
					}
					if _, err := p.pool.Raw().Exec(p.ctx, history[0].UpSQL()); err != nil {
						t.Fatal("install the additive preview association table", err)
					}
				}
				p.config.RetainAccountAssociation = mode != "default"
				var err error
				p.service, err = NewProxyPreviewServiceWithProviderAuthority(p.completion, p.config, authority)
				if err != nil {
					t.Fatal(err)
				}
			})
			count := func() int64 {
				t.Helper()
				if mode == "default" {
					var absent bool
					if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT to_regclass($1) IS NULL`, rpQuotedSchema(preview.completion.start.config.Schema)+".proxy_preview_account_associations").Scan(&absent); err != nil || !absent {
						t.Fatal("ordinary completion gained an association migration prerequisite", err)
					}
					return 0
				}
				var n int64
				if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT count(*) FROM `+rpQuotedSchema(preview.completion.start.config.Schema)+`.proxy_preview_account_associations`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			if count() != 0 {
				t.Fatal("anonymous Bind acquired an account association")
			}
			if mode == "foreign_browser" {
				_, request.Handoff.FlowCookie = preview.issueBrowser(t, production.request.Remember)
			}
			if mode == "rollback" {
				if _, err := preview.pool.Raw().Exec(preview.ctx, `CREATE SEQUENCE onetap_sessions.association_commit_observed;
CREATE FUNCTION onetap_sessions.reject_association_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF (SELECT count(*) FROM `+rpQuotedSchema(preview.completion.start.config.Schema)+`.proxy_preview_account_associations)<>1 THEN
RAISE EXCEPTION 'fixture expected association in the same Work'; END IF;
PERFORM nextval('onetap_sessions.association_commit_observed');
RAISE EXCEPTION USING ERRCODE='40001', MESSAGE='fixture requested association abort'; END $$;
CREATE CONSTRAINT TRIGGER reject_association_commit AFTER INSERT ON onetap_sessions.session_issuances
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onetap_sessions.reject_association_commit()`); err != nil {
					t.Fatal(err)
				}
			}
			result, err := preview.service.Complete(preview.ctx, request)
			if mode == "rollback" || mode == "foreign_browser" {
				if err == nil || result.Session.CommitOutcome == identity.CommitOutcomeCommitted || count() != 0 {
					t.Fatal("refused completion retained association or session", err)
				}
				proxyPreviewSessionNoDelivery(t, result)
				proxyPreviewSessionState(t, preview, request.FlowID, false)
				if mode == "rollback" {
					var reached bool
					if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT is_called FROM onetap_sessions.association_commit_observed`).Scan(&reached); err != nil || !reached {
						t.Fatal("rollback did not reach actual COMMIT", err)
					}
				}
				return
			}
			if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("completion did not commit", err)
			}
			proxyPreviewSessionDelivery(t, preview, production, request.Handoff.FlowCookie, result)
			proxyPreviewSessionState(t, preview, request.FlowID, true)
			want := int64(0)
			if mode == "selected" {
				want = 1
			}
			if count() != want {
				t.Fatal("association selection did not match committed session", count(), want)
			}
			if mode == "selected" {
				var exact bool
				if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT a.user_id='preview-user' AND a.account_id='preview-account' AND a.account_version=1 AND a.social_link_version=1 AND a.preparation_generation>0 AND a.origin_command_id=b.origin_command_id AND a.callback_command_id=b.callback_command_id AND b.version=2 FROM `+rpQuotedSchema(preview.completion.start.config.Schema)+`.proxy_preview_account_associations a JOIN `+rpQuotedSchema(preview.completion.start.config.Schema)+`.proxy_preview_bindings b USING(tenant_id,flow_id) WHERE a.tenant_id=$1 AND a.flow_id=$2`, preview.config.TenantID, request.FlowID).Scan(&exact); err != nil || !exact {
					t.Fatal("association did not retain the exact native resolved account and original", err)
				}
			}
			replay, _ := preview.service.Complete(preview.ctx, request)
			proxyPreviewSessionNoDelivery(t, replay)
			if count() != want {
				t.Fatal("replay changed associations")
			}
			proxyPreviewProductionHasNoIdentity(t, production)
		})
	}
}
