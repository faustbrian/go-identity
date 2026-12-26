//go:build integration

package reference

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// Reference cannot compose impersonation beside organization deletion yet
// (deletion refuses MFA graphs), so this drives the consumer's check and
// seal directly against minimal tables of the two owners.
func TestOrganizationDeletionImpersonationConsumer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	if dsn == "" {
		t.Fatal("explicit disposable loopback identity_test DSN required")
	}
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var unique [8]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	name := "deletion_impersonation_" + hex.EncodeToString(unique[:])
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error("owned database cleanup failed", err)
		}
		_ = admin.Close(cleanup)
	})
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = name
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, `CREATE SCHEMA organization;
CREATE TABLE organization.organizations(tenant_id text,organization_id text,version numeric,state text);
INSERT INTO organization.organizations VALUES('tenant','deleted',7,'archived'),('tenant','closed',8,'deleted')`); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	profile := identity.LifecycleEventKernelLifecycleSHA256V1
	event := strings.Repeat("ab", 32)
	run := func(org organization.ID) (*identity.LifecycleAcknowledgementV1, error) {
		t.Helper()
		var recorded *identity.LifecycleAcknowledgementV1
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return acknowledgeImpersonationIn(ctx, tx, "tenant", OrganizationDeletionReconcileRequest{OrganizationID: org, CascadeID: cascade, Generation: 1}, profile, event, key, func(ack identity.LifecycleAcknowledgementV1) error {
				recorded = &ack
				return nil
			})
		})
		return recorded, err
	}
	// Without the impersonation schema nothing can be scoped to the
	// organization: not applicable at the archived version.
	ack, err := run("deleted")
	if err != nil || ack == nil || ack.Record().Status != identity.LifecycleAcknowledgementNotApplicable || ack.Record().CheckpointVersion != 7 || ack.Record().ConsumerID != "identity/impersonation" {
		t.Fatal("the impersonation consumer did not settle not applicable", ack, err)
	}
	// A closed organization is answered by Close; nothing is sealed.
	if ack, err := run("closed"); err != nil || ack != nil {
		t.Fatal("a closed organization was acknowledged", ack, err)
	}
	if _, err := conn.Exec(ctx, `CREATE SCHEMA identity_impersonation;
CREATE TABLE identity_impersonation.active_grants(tenant_id text,scope jsonb);
INSERT INTO identity_impersonation.active_grants VALUES('tenant','["invoice.read"]'),('other','["organization.read"]')`); err != nil {
		t.Fatal(err)
	}
	// Ordinary grants, and another tenant's, leave it not applicable.
	if ack, err := run("deleted"); err != nil || ack == nil {
		t.Fatal("ordinary grants blocked the impersonation consumer", err)
	}
	// A grant naming an organization permission, in any case, is a fault.
	if _, err := conn.Exec(ctx, `INSERT INTO identity_impersonation.active_grants VALUES('tenant','["invoice.read","Organization:Members"]')`); err != nil {
		t.Fatal(err)
	}
	if ack, err := run("deleted"); !errors.As(err, new(identity.UnavailableError)) || ack != nil {
		t.Fatal("an organization-scoped grant was acknowledged", ack, err)
	}
}
