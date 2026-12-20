//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// Reuse the original composed journeys and their exact native owner checks;
// only dispatch changes to the consumer-owned command/result boundary.
type referencePreferenceLifecycleAnonymize struct {
	*reference.UserAnonymizationLocalePreferenceWorker
	command i18n.PreferenceLifecycleCommand
	t       *testing.T
}

func (w referencePreferenceLifecycleAnonymize) Contribute(ctx context.Context, s kernel.UserAnonymizeCascadeScope, limit int) (i18npg.PreferenceAnonymizationResult, error) {
	c := w.command
	c.Key = i18n.PreferenceKey{TenantID: s.TenantID, SubjectID: s.UserID}
	c.CascadeID = s.CascadeID
	c.Generation = s.Generation
	c.Limit = limit
	got, err := w.ContributePreferenceLifecycle(ctx, c)
	assertPreferenceLifecycleResult(w.t, c, got, err)
	return i18npg.PreferenceAnonymizationResult{State: i18npg.PreferenceAnonymizationState(got.State), Held: got.Held, Acknowledgement: got.Acknowledgement}, err
}

type referencePreferenceLifecycleDeletion struct {
	*i18npg.DeletionPreferenceContributor
	command i18n.PreferenceLifecycleCommand
	t       *testing.T
}

func (w referencePreferenceLifecycleDeletion) Contribute(ctx context.Context, s kernel.DeletionCascadeScope, limit int) (i18npg.PreferenceDeletionResult, error) {
	c := w.command
	c.Key = i18n.PreferenceKey{TenantID: s.TenantID, SubjectID: s.UserID}
	c.CascadeID = s.CascadeID
	c.Generation = s.Generation
	c.Limit = limit
	got, err := w.ContributePreferenceLifecycle(ctx, c)
	assertPreferenceLifecycleResult(w.t, c, got, err)
	return i18npg.PreferenceDeletionResult{State: i18npg.PreferenceDeletionState(got.State), Held: got.Held, Acknowledgement: got.Acknowledgement}, err
}

func assertPreferenceLifecycleResult(t *testing.T, c i18n.PreferenceLifecycleCommand, r i18n.PreferenceLifecycleResult, err error) {
	t.Helper()
	if err == nil || r.State == i18n.PreferenceLifecycleOutcomeUnknown {
		if r.ValidateFor(c) != nil {
			t.Fatal("native lifecycle output changed exact typed binding")
		}
	} else if r.Acknowledgement.Valid() {
		t.Fatal("failed typed dispatch disclosed completion")
	}
}

func provePreferenceLifecycleBindingDenials(t *testing.T, ctx context.Context, owner i18n.PreferenceLifecycleContributor, c i18n.PreferenceLifecycleCommand) {
	t.Helper()
	for _, edit := range []func(*i18n.PreferenceLifecycleCommand){
		func(c *i18n.PreferenceLifecycleCommand) { c.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(c *i18n.PreferenceLifecycleCommand) { c.PrivacyEpoch++ },
		func(c *i18n.PreferenceLifecycleCommand) { c.ExpectedVersion++ },
		func(c *i18n.PreferenceLifecycleCommand) { c.Generation++ },
		func(c *i18n.PreferenceLifecycleCommand) { c.Key.SubjectID = "other-subject" },
	} {
		changed := c
		edit(&changed)
		result, err := owner.ContributePreferenceLifecycle(ctx, changed)
		if err == nil || result.Acknowledgement.Valid() {
			t.Fatal("changed original command/epoch/version/generation crossed native lifecycle authority")
		}
	}
}

func referencePreferenceLifecycleDeletionCommand(t *testing.T, ctx context.Context, f liveStores, s kernel.DeletionCascadeScope, prior uint64) i18n.PreferenceLifecycleCommand {
	t.Helper()
	var epochText string
	var commandID string
	// Inspect only this already-admitted disposable native generation; no owner
	// facts or authority are manufactured by the fixture.
	if err := f.pool.Raw().QueryRow(ctx, `SELECT translate(rtrim(encode(command_key,'base64'),'='),'+/','-_'),privacy_epoch::text FROM identity.deletion_cascades WHERE tenant_id=$1 AND user_id=$2 AND cascade_id=$3 AND generation=1`, string(s.TenantID), string(s.UserID), string(s.CascadeID)).Scan(&commandID, &epochText); err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return i18n.PreferenceLifecycleCommand{Operation: i18n.PreferenceLifecycleDelete, Key: i18n.PreferenceKey{TenantID: s.TenantID, SubjectID: s.UserID}, CommandID: identity.CommandID(commandID), CascadeID: s.CascadeID, Generation: s.Generation, ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: epoch, ExpectedVersion: prior, Limit: 1}
}
