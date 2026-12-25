//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// installProxyPreview adds the preview binding, association and proxy
// anonymization histories to the fixture's OAuth schema.
func (f oauthAnonymizationFixture) installProxyPreview(t *testing.T) {
	t.Helper()
	f.installProxyPreviewWith(t, true)
}

func (f oauthAnonymizationFixture) installProxyPreviewWith(t *testing.T, associations bool) {
	t.Helper()
	sources := []migrations.Source{ProxyPreviewBindingMigrationSource{Schema: "oauth_rp", Version: 300}}
	if associations {
		sources = append(sources, ProxyPreviewAssociationMigrationSource{Schema: "oauth_rp", Version: 301})
	}
	sources = append(sources, ProxyPreviewAnonymizationMigrationSource{Schema: "oauth_rp", Version: 302})
	for _, source := range sources {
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
}

// associate records one preview flow for the user, settled or still open.
func (f oauthAnonymizationFixture) associate(t *testing.T, user, flow string, settled bool) {
	t.Helper()
	version, proof, settledAt := 2, "NULL", "clock_timestamp()"
	if !settled {
		version, proof, settledAt = 1, "decode('09','hex')", "NULL"
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO oauth_rp.proxy_preview_bindings(tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,binding_ciphertext,proof_ciphertext,version,settled_at)
 VALUES('tenant',$1::text,decode(md5('origin-'||$1::text),'hex'),decode(md5('callback-'||$1::text),'hex'),date_trunc('second',clock_timestamp()),date_trunc('second',clock_timestamp())+interval '4 minutes',decode('08','hex'),`+proof+`,$2,`+settledAt+`)`, flow, version); err != nil {
		t.Fatal("seed preview binding", err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO oauth_rp.proxy_preview_account_associations(tenant_id,flow_id,origin_command_id,callback_command_id,user_id,account_id,account_version,social_link_version,preparation_generation)
 VALUES('tenant',$1::text,decode(md5('origin-'||$1::text),'hex'),decode(md5('callback-'||$1::text),'hex'),$2::text,'account-'||$2::text,5,7,1)`, flow, user); err != nil {
		t.Fatal("seed preview association", err)
	}
}

func (f oauthAnonymizationFixture) associations(t *testing.T, user string) (rows int, digest string) {
	t.Helper()
	if err := f.db.QueryRow(f.ctx, `SELECT count(*),coalesce(md5(string_agg(to_jsonb(a)::text,',' ORDER BY flow_id)),'') FROM oauth_rp.proxy_preview_account_associations a WHERE tenant_id='tenant' AND user_id=$1`, user).Scan(&rows, &digest); err != nil {
		t.Fatal(err)
	}
	return rows, digest
}

// The preview consumer keeps the pseudonymous associations unchanged, fails
// closed on an association over an unsettled binding (an integrity fault the
// product cannot produce), records one signed applied acknowledgement, and
// lets a recorded one win over a later hold.
func TestProxyPreviewAnonymizationAcknowledgesOnceAndKeepsAssociations(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.installProxyPreview(t)
	f.associate(t, "user-a", "flow-a-settled", true)
	f.associate(t, "user-b", "flow-b-open", false)
	scope := f.admitFor(t, "user-a", "identity/oauth/proxy")
	worker, err := NewProxyPreviewAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = worker.ReadUserAnonymizeOAuthProxyCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(err, ErrUserAnonymizationAcknowledgementAbsent) {
		t.Fatal("an absent acknowledgement did not read as pending", err)
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=$1,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $1 THEN 1 ELSE 0 END WHERE tenant_id='tenant' AND user_id='user-a'`, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(true)
	if got, err := worker.Complete(f.ctx, scope); err != nil || got.State != UserAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a hold did not leave the scope unacknowledged", err)
	}
	setHold(false)
	// Hand-seeded integrity fault: the product only associates settled
	// bindings, so this state proves the assertion fails closed.
	f.associate(t, "user-a", "flow-a-open", false)
	if got, err := worker.Complete(f.ctx, scope); err != (identity.UnavailableError{}) || got.Acknowledgement.Valid() {
		t.Fatal("an association over an unsettled binding did not fail closed", err)
	}
	if _, err := f.db.Exec(f.ctx, `UPDATE oauth_rp.proxy_preview_bindings SET version=2,proof_ciphertext=NULL,settled_at=clock_timestamp() WHERE flow_id='flow-a-open'`); err != nil {
		t.Fatal(err)
	}
	beforeRows, before := f.associations(t, "user-a")
	got, err := worker.Complete(f.ctx, scope)
	r := got.Acknowledgement.Record()
	if err != nil || got.State != UserAnonymizationApplied || r.ConsumerID != "identity/oauth/proxy" || r.CascadeID != scope.CascadeID ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 1 || r.MutationVersion != 1 {
		t.Fatal("the proxy consumer did not acknowledge", err)
	}
	if afterRows, after := f.associations(t, "user-a"); afterRows != 2 || beforeRows != 2 || after != before {
		t.Fatal("anonymization changed the pseudonymous associations")
	}
	setHold(true)
	if again, err := worker.Complete(f.ctx, scope); err != nil || again.State != UserAnonymizationApplied || again.Acknowledgement.Record() != r {
		t.Fatal("a later hold hid the recorded acknowledgement", err)
	}
	if status, err := worker.Status(f.ctx, scope); err != nil || status.Acknowledgement.Record() != r {
		t.Fatal("status did not return the original acknowledgement", err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := worker.ReadUserAnonymizeOAuthProxyCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if err != nil || completion.Record() != r {
		t.Fatal("the completion source did not return the original acknowledgement", err)
	}
	if _, err := f.db.Exec(f.ctx, `DELETE FROM oauth_rp.proxy_user_anonymize_acknowledgements`); err == nil {
		t.Fatal("the acknowledgement was deletable")
	}
	var open int
	if err := f.db.QueryRow(f.ctx, `SELECT count(*) FROM oauth_rp.proxy_preview_bindings WHERE flow_id='flow-b-open' AND version=1`).Scan(&open); err != nil || open != 1 {
		t.Fatal("anonymization changed another user's open binding", err)
	}
}

// A preview without association retention keeps no user-keyed proxy state, so
// the not-applicable consumer acknowledges from the acknowledgement table
// alone; the applied consumer fails closed there, and the not-applicable one
// refuses a schema that holds an association for the user.
func TestProxyPreviewAnonymizationNotApplicableWithoutAssociations(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.installProxyPreviewWith(t, false)
	scope := f.admitFor(t, "user-a", "identity/oauth/proxy")
	if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant' AND user_id='user-a' AND legal_hold`); err != nil {
		t.Fatal(err)
	}
	applied, err := NewProxyPreviewAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := applied.Complete(f.ctx, scope); err != (identity.UnavailableError{}) || got.Acknowledgement.Valid() {
		t.Fatal("the applied consumer acknowledged without association custody", err)
	}
	worker, err := NewProxyPreviewAnonymizationNotApplicable(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := worker.Complete(f.ctx, scope)
	r := got.Acknowledgement.Record()
	if err != nil || got.State != UserAnonymizationNotApplicable || r.Status != identity.LifecycleAcknowledgementNotApplicable ||
		r.ConsumerID != "identity/oauth/proxy" || r.CheckpointVersion != 1 || r.MutationVersion != 1 {
		t.Fatal("the not-applicable consumer did not acknowledge", err)
	}
	if again, err := worker.Complete(f.ctx, scope); err != nil || again.Acknowledgement.Record() != r {
		t.Fatal("a repeat did not return the original not-applicable acknowledgement", err)
	}
	if status, err := applied.Status(f.ctx, scope); err != nil || status.State != UserAnonymizationNotApplicable || status.Acknowledgement.Record() != r {
		t.Fatal("the applied consumer did not return the recorded not-applicable acknowledgement", err)
	}
}

func TestProxyPreviewAnonymizationNotApplicableRefusesAnAssociatedUser(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.installProxyPreview(t)
	f.associate(t, "user-a", "flow-a-settled", true)
	scope := f.admitFor(t, "user-a", "identity/oauth/proxy")
	if _, err := f.db.Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='tenant' AND user_id='user-a' AND legal_hold`); err != nil {
		t.Fatal(err)
	}
	worker, err := NewProxyPreviewAnonymizationNotApplicable(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Complete(f.ctx, scope); !errors.As(err, new(identity.ConflictError)) || got.Acknowledgement.Valid() {
		t.Fatal("not-applicable acknowledged a user with a retained association", err)
	}
}

// The not-applicable variant acknowledges a user with no association even
// where the association table exists; once sealed, that acknowledgement wins
// over a later switch to the applied variant.
func TestProxyPreviewAnonymizationNotApplicableWithAnEmptyAssociationTable(t *testing.T) {
	f := newOAuthAnonymizationFixture(t)
	f.installProxyPreview(t)
	f.associate(t, "user-b", "flow-b-settled", true)
	scope := f.admitFor(t, "user-a", "identity/oauth/proxy")
	notApplicable, err := NewProxyPreviewAnonymizationNotApplicable(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	got, err := notApplicable.Complete(f.ctx, scope)
	r := got.Acknowledgement.Record()
	if err != nil || got.State != UserAnonymizationNotApplicable || r.Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("an unassociated user was not acknowledged not-applicable", err)
	}
	f.associate(t, "user-a", "flow-a-after-switch", true)
	applied, err := NewProxyPreviewAnonymization(f.pool, oauthAnonymizationConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	again, err := applied.Complete(f.ctx, scope)
	if err != nil || again.State != UserAnonymizationNotApplicable || again.Acknowledgement.Record() != r {
		t.Fatal("a later switch to the applied variant did not return the sealed acknowledgement", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := applied.ReadUserAnonymizeOAuthProxyCompletion(f.ctx, tx, scope)
	_ = tx.Rollback(f.ctx)
	if err != nil || completion.Record() != r {
		t.Fatal("the completion source did not return the sealed acknowledgement after the switch", err)
	}
}
