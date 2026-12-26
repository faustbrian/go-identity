//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// organizationDeletionDeliveryStandIn creates the organization owner's tables
// this consumer reads, with only the columns it reads; the Reference journey
// runs against the organization owner's real histories.
const organizationDeletionDeliveryStandIn = `CREATE SCHEMA organization;
CREATE TABLE organization.organizations(tenant_id text NOT NULL,organization_id text NOT NULL,state text NOT NULL,credential_version numeric NOT NULL,PRIMARY KEY(tenant_id,organization_id));
CREATE TABLE organization.invitations(tenant_id text NOT NULL,organization_id text NOT NULL,invitation_id text NOT NULL,delivery_effect_id text NOT NULL,PRIMARY KEY(tenant_id,organization_id,invitation_id));
CREATE TABLE organization.command_effects(command_id text PRIMARY KEY,tenant_id text NOT NULL,organization_id text NOT NULL,operation text NOT NULL,delivery_effect_id text);
CREATE INDEX organization_command_effects_invitation_delivery ON organization.command_effects(tenant_id,organization_id)
 WHERE operation IN ('identity.organization.invitation-send','identity.organization.invitation.resend')`

var planRows = regexp.MustCompile(`actual rows=([0-9.]+) loops=([0-9]+)`)

func organizationDeletionDeliveryConfig(t *testing.T) OrganizationDeletionConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(2, [32]byte{0x44})
	if err != nil {
		t.Fatal(err)
	}
	return OrganizationDeletionConfig{EvidenceKey: key, Limit: 16, AuditActorID: "organization-deletion", AuditCorrelationID: "organization-deletion", AuditPolicyID: "organization-deletion", AuditPolicyVersion: 1}
}

func applyOrganizationDeletionDelivery(ctx context.Context, t *testing.T, pool *pgxpool.Pool, c *OrganizationDeletionDeliveryConsumer, s OrganizationDeletionScope) (OrganizationDeletionResult, error) {
	t.Helper()
	var out OrganizationDeletionResult
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		out, err = c.Apply(ctx, tx, s)
		return err
	})
	return out, err
}

// The delivery consumer retires the queued payloads of the organization's
// invitation deliveries (its invitations' and its resends'), erases an
// expired one already with the provider, waits for one with the provider
// before its expiry, and acknowledges applied once nothing is left. Payloads
// outside the organization are untouched; missing invitation storage is
// refused and an organization without invitation deliveries acknowledges
// not-applicable.
func TestOrganizationDeletionDeliveryRetiresInvitationPayloads(t *testing.T) {
	ctx, pool, owned, custody, binding, intents := anonymizePayloadFixture(t)
	config := organizationDeletionDeliveryConfig(t)
	if _, err := NewOrganizationDeletionDeliveryConsumer(ctx, owned, custody, config); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("the consumer was built without the organization invitation storage", err)
	}
	if _, err := pool.Exec(ctx, organizationDeletionDeliveryStandIn); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{receiptSchemaSQL, reconciliationSchemaSQL, reconciliationCommandSchemaSQL, reconciliationQuerySchemaSQL} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal("install retained provider outcome custody", err)
		}
	}
	expired := seedExpiredPrivacyPayload(t, ctx, pool, custody.store, binding, 9, "outcome-unknown")
	// An invitation whose send delivery waits for a retry is resent: the
	// resend replaces the delivery in organization.invitations, so the send's
	// payload is reachable only through its send command.
	send := binding
	send.CommandID, send.OperationID = "c2VuZC1iZWZvcmUtcnNuZA", "identity.organization.invitation-send"
	sendID := anonymizePayloadCommandKey(t, send.CommandID)
	if _, err := pool.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, sendID, string(send.TenantID), send.OperationID, bytes.Repeat([]byte{1}, 32), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, sendID, string(send.TenantID), send.OperationID); err != nil {
		t.Fatal(err)
	}
	replaced := seedExpiredPrivacyPayload(t, ctx, pool, custody.store, send, 0, "retry-wait")
	tenant, org := string(binding.TenantID), "organization-a"
	for _, row := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organization.organizations VALUES($1,$2,'active',1),($1,'organization-b','archived',2)`, []any{tenant, org}},
		{`INSERT INTO organization.invitations VALUES($1,$2,'invite-queued',$3),($1,$2,'invite-provider',$4),($1,$2,'invite-expired',$5)`, []any{tenant, org, intents[0].EffectID, intents[2].EffectID, expired.binding.Intent.EffectID}},
		{`INSERT INTO organization.command_effects VALUES('cmVzZW5kLXF1ZXVlZC0wMA',$1,$2,$5,$3),('cmVzZW5kLXByb3ZpZGVyMA',$1,$2,$5,$4),($6,$1,$2,'identity.organization.invitation-send',NULL),('dW5yZWxhdGVkLTAwMDAwMA',$1,$2,'identity.organization.member.add',NULL)`,
			[]any{tenant, org, intents[1].EffectID, intents[3].EffectID, "identity.organization.invitation.resend", string(send.CommandID)}},
	} {
		if _, err := pool.Exec(ctx, row.sql, row.args...); err != nil {
			t.Fatal(err)
		}
	}
	consumer, err := NewOrganizationDeletionDeliveryConsumer(ctx, owned, custody, config)
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionScope{TenantID: binding.TenantID, OrganizationID: org, CascadeID: cascade, Generation: 1, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	if _, err := applyOrganizationDeletionDelivery(ctx, t, pool, consumer, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the consumer ran for an active organization", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE organization.organizations SET state='archived',credential_version=2 WHERE tenant_id=$1 AND organization_id=$2`, tenant, org); err != nil {
		t.Fatal(err)
	}
	first, err := applyOrganizationDeletionDelivery(ctx, t, pool, consumer, scope)
	if err != nil || first.Retired != 4 || first.Remaining || !first.Waiting || first.Acknowledgement.Valid() {
		t.Fatal("the first pass did not retire the queued and expired payloads and wait for the provider", first, err)
	}
	state := func(effect string) (string, bool) {
		t.Helper()
		var s string
		var erased bool
		if err := pool.QueryRow(ctx, `SELECT state,ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL FROM identity.delivery_intents WHERE effect_id=$1`, effect).Scan(&s, &erased); err != nil {
			t.Fatal(err)
		}
		return s, erased
	}
	for _, effect := range []string{intents[0].EffectID, intents[1].EffectID} {
		if s, erased := state(effect); s != "cancelled" || !erased {
			t.Fatal("a queued invitation payload was not cancelled and erased", s, erased)
		}
	}
	if s, erased := state(replaced.binding.Intent.EffectID); s != "expired" || !erased {
		t.Fatal("the send payload a resend replaced was not retired", s, erased)
	}
	if s, erased := state(expired.binding.Intent.EffectID); s != "outcome-unknown" || !erased {
		t.Fatal("the expired invitation payload with the provider was not erased", s, erased)
	}
	for _, effect := range []string{intents[2].EffectID, intents[3].EffectID} {
		if _, erased := state(effect); erased {
			t.Fatal("an unexpired payload with the provider was erased")
		}
	}
	// The provider settles both remaining deliveries.
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET state='confirmed',ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp() WHERE effect_id IN ($1,$2)`, intents[2].EffectID, intents[3].EffectID); err != nil {
		t.Fatal(err)
	}
	done, err := applyOrganizationDeletionDelivery(ctx, t, pool, consumer, scope)
	record := done.Acknowledgement.Record()
	if err != nil || done.Retired != 0 || done.Remaining || done.Waiting || record.ConsumerID != "identity/delivery" || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 2 {
		t.Fatal("the settled organization was not acknowledged applied at its epoch", done, err)
	}
	var untouched int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE effect_id NOT IN ($1,$2,$3,$4,$5,$6) AND ciphertext IS NOT NULL`, intents[0].EffectID, intents[1].EffectID, intents[2].EffectID, intents[3].EffectID, expired.binding.Intent.EffectID, replaced.binding.Intent.EffectID).Scan(&untouched); err != nil || untouched == 0 {
		t.Fatal("payloads outside the organization were erased", err, untouched)
	}
	other := scope
	other.OrganizationID = "organization-b"
	none, err := applyOrganizationDeletionDelivery(ctx, t, pool, consumer, other)
	if err != nil || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("an organization without invitation deliveries was not acknowledged not-applicable", none, err)
	}
	// Each pass reads the organization's invitation deliveries through the
	// command effect index and the intent keys, never walking the tenant's
	// other rows: 20000 unrelated intents, command effects and invitations of
	// the same tenant's other organizations are added.
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO identity.delivery_intents SELECT (pg_catalog.jsonb_populate_record(NULL::identity.delivery_intents, pg_catalog.to_jsonb(d)||pg_catalog.jsonb_build_object(
 'effect_id',encode(sha256(convert_to('unrelated-'||g,'UTF8')),'hex'),
 'command_id','\x'||encode(substr(sha256(convert_to('unrelated-command-'||g,'UTF8')),1,16),'hex'),
 'state',CASE WHEN g%2=0 THEN 'planned' ELSE 'submitted' END))).*
 FROM (SELECT * FROM identity.delivery_intents WHERE ciphertext IS NOT NULL ORDER BY effect_id LIMIT 1) d, generate_series(1,20000) g`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization.command_effects SELECT translate(rtrim(encode(substr(sha256(convert_to('unrelated-command-'||g,'UTF8')),1,16),'base64'),'='),'+/','-_'),$1,'other-'||(g%500),
 'identity.organization.invitation-send',NULL FROM generate_series(1,20000) g`, tenant)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization.invitations SELECT $1,'other-'||(g%500),'invite-'||g,encode(sha256(convert_to('unrelated-'||g,'UTF8')),'hex') FROM generate_series(1,20000) g`, tenant)
		return err
	}); err != nil {
		t.Fatal("seed unrelated intents of the tenant", err)
	}
	if _, err := pool.Exec(ctx, `ANALYZE identity.delivery_intents; ANALYZE organization.command_effects; ANALYZE organization.invitations`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{organizationQueuedPayloadsSQL, organizationExpiredPayloadsSQL, organizationPayloadStateSQL} {
		args := []any{custody.store.deployment, tenant, org}
		if strings.Contains(statement, "$4") {
			args = append(args, 16)
		}
		rows, err := pool.Query(ctx, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) "+statement, args...)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		plan := strings.Join(lines, "\n")
		t.Log(plan)
		if strings.Contains(plan, "Seq Scan") || strings.Contains(plan, "SubPlan") || !strings.Contains(plan, "organization_command_effects_invitation_delivery") {
			t.Fatal("an organization deletion pass walks the tenant's rows", plan)
		}
		for _, line := range lines {
			if m := planRows.FindStringSubmatch(line); m != nil && strings.Contains(line, " on ") {
				rows, _ := strconv.ParseFloat(m[1], 64)
				loops, _ := strconv.ParseFloat(m[2], 64)
				if rows*loops > 100 {
					t.Fatal("an organization deletion pass reads the tenant's unrelated rows", line)
				}
			}
		}
	}
	if _, err := pool.Exec(ctx, `DROP INDEX organization.organization_command_effects_invitation_delivery`); err != nil {
		t.Fatal(err)
	}
	if _, err := applyOrganizationDeletionDelivery(ctx, t, pool, consumer, scope); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("a pass ran without the invitation delivery index", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := applyOrganizationDeletionDelivery(cancelled, t, pool, consumer, scope); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled pass was not the caller's cause", err)
	}
}
