//go:build integration

package reference_test

import (
	"errors"
	"testing"

	scimorganization "github.com/faustbrian/go-scim/organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Consume the real Reference inventory already admitted through its separate
// source-scoped read permission. Mapping policy does not infer a directory
// command or substitute the resource ID for its observed local identity link.
func proveReferenceDirectoryUserMappingObservation(t *testing.T, config scimorganization.DirectoryUserMappingConfig, inventory ssopg.DirectoryUserInventoryDrift) {
	t.Helper()
	mapper, err := scimorganization.NewDirectoryUserMapper(config)
	if err != nil {
		t.Fatal("construct the exact versioned source User policy", err)
	}
	mapped, denied := 0, 0
	for _, entry := range inventory.Users {
		observation := scimorganization.DirectoryUserMappingObservation{
			TenantID: config.TenantID, OrganizationID: config.OrganizationID,
			ProviderID: config.ProviderID, ConnectionID: config.ConnectionID, MappingVersion: config.MappingVersion,
			ResourceID: entry.Source.ResourceID, UserID: entry.Source.UserID,
		}
		target, err := mapper.SelectDirectoryUserTarget(observation)
		if entry.Source.ResourceID != config.Members[0].MemberID {
			if !errors.Is(err, scimorganization.ErrMappingDenied) || target != (scimorganization.DirectoryUserMappingTarget{}) {
				t.Fatal("an inventoried but unconfigured source User selected a target", err)
			}
			denied++
			continue
		}
		if err != nil || target.UserID != config.Members[0].UserID || target.UserID != entry.Source.UserID {
			t.Fatal("genuine source inventory did not retain the configured actual local link", err)
		}
		mapped++
		for _, change := range []struct {
			name string
			edit func(*scimorganization.DirectoryUserMappingObservation)
		}{
			{"connection", func(o *scimorganization.DirectoryUserMappingObservation) { o.ConnectionID = "another-connection" }},
			{"mapping version", func(o *scimorganization.DirectoryUserMappingObservation) { o.MappingVersion++ }},
			{"actual local link", func(o *scimorganization.DirectoryUserMappingObservation) { o.UserID = "another-user" }},
		} {
			changed := observation
			change.edit(&changed)
			if target, err := mapper.SelectDirectoryUserTarget(changed); !errors.Is(err, scimorganization.ErrMappingDenied) || target != (scimorganization.DirectoryUserMappingTarget{}) {
				t.Fatal("changed "+change.name+" selected the inventoried User", err)
			}
		}
	}
	if !inventory.Complete || mapped != 1 || denied != 1 {
		t.Fatal("consumer did not observe both the mapped and unconfigured real source User")
	}
}
