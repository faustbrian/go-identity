//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// Only external application policy is selected here. Sessions, target users,
// stored credentials, safe reads and primary owner status are genuine native owners.
type administratorMetadataPolicy struct {
	admin, target identity.UserID
	deny          bool
}

func (p *administratorMetadataPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	d, err := (&baselineEvaluator{}).Evaluate(ctx, r)
	if err == nil && (r.Action == "identity.apikey.get" || r.Action == "identity.apikey.list") && r.Resource.Type == "api-key-user" {
		d.Outcome = authorization.Deny
		if !p.deny && r.Tenant == baselineTenant && r.Subject.Kind == authorization.SubjectUser && string(r.Subject.ID) == string(p.admin) && string(r.Resource.ID) == string(p.target) {
			d.Outcome = authorization.Allow
		}
	}
	return d, err
}

func TestGenuineAdministratorMetadataSeparatesActorAndTarget(t *testing.T) {
	f := setupNativeConsumer(t)
	target, targetID := f.register()
	policy := &administratorMetadataPolicy{admin: f.user, target: targetID}
	config := metadataPolicy(t, f.config, metadataConsumerPolicy{base: policy})
	service, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	installMetadataPages(t, f, false)
	first := metadataIssue(t, f, service, target, "administrator-first-target")
	second := metadataIssue(t, f, service, target, "administrator-second-target")
	adminKey := metadataIssue(t, f, service, f.caller, "administrator-own-key")
	before := metadataState(t, f)
	get := apikey.AdministrativeGetRequest{Authentication: f.caller, UserID: targetID, KeyID: first.ID}
	got, err := service.GetForUser(f.ctx, get)
	if err != nil || got.Record.ID != first.ID || got.Record.Owner.Spec().UserID != targetID {
		t.Fatal("explicit real administrator could not read target's safe record", err)
	}
	request := apikey.AdministrativeListRequest{Authentication: f.caller, UserID: targetID, Limit: 1}
	var seen []apikey.KeyID
	var firstCursor string
	for i := 0; i < 2; i++ {
		page, err := service.ListForUser(f.ctx, request)
		if err != nil || len(page.Records) != 1 || page.Records[0].Owner.Spec().UserID != targetID {
			t.Fatal("administrator page lost exact target", err)
		}
		seen = append(seen, page.Records[0].ID)
		request.Cursor = page.NextCursor
		if i == 0 {
			firstCursor = page.NextCursor
		}
	}
	wanted := []apikey.KeyID{first.ID, second.ID}
	slices.Sort(wanted)
	if !slices.Equal(seen, wanted) || firstCursor == "" || request.Cursor != "" {
		t.Fatal("administrator pagination repeated or escaped target")
	}
	if out, err := service.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("existing self path acquired target selection", err)
	}
	get.KeyID = adminKey.ID
	if out, err := service.GetForUser(f.ctx, get); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("administrator target constraint leaked another owner's record", err)
	}
	get.KeyID = first.ID
	get.Authentication = target
	if out, err := service.GetForUser(f.ctx, get); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("owner session substituted for explicit administrator permission", err)
	}
	get.Authentication = f.caller
	policy.deny = true
	if out, err := service.GetForUser(f.ctx, get); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("withdrawn administrator permission still read target", err)
	}
	request.Cursor = firstCursor
	if out, err := service.ListForUser(f.ctx, request); !errors.Is(err, apikey.ErrDenied) || len(out.Records) != 0 {
		t.Fatal("saved page cursor bypassed current administrator permission", err)
	}
	policy.deny = false
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(targetID)); err != nil {
		t.Fatal(err)
	}
	if out, err := service.GetForUser(f.ctx, get); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("inactive target retained administrator management", err)
	}
	get.UserID = "missing-owner"
	policy.target = get.UserID
	if out, err := service.GetForUser(f.ctx, get); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("missing owner was enumerated", err)
	}
	if before != metadataState(t, f) {
		t.Fatal("administrator metadata changed key/configuration/command state")
	}
}
