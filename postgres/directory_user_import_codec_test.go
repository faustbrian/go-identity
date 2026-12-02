package postgres

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func directoryUserImportCodecInput() identity.DirectoryUserImportCommand {
	binding := codecBinding()
	binding.OperationID = identity.DirectoryUserImportOperation
	binding.SchemaID = identity.DirectoryUserImportSchema
	binding.RecordID = "configured-source"
	binding.ActorKind = authorization.SubjectServiceAccount
	return identity.DirectoryUserImportCommand{
		Binding: binding,
		Snapshot: identity.DirectoryUserImportSnapshot{
			TenantID: binding.TenantID, SourceID: identity.DirectorySourceID(binding.RecordID),
			ExternalID: "synthetic-private-external-user", UserID: binding.UserID,
			SourceVersion: ^uint64(0) - 1, State: identity.DirectoryUserSourcePresent,
		},
		Authority: identity.DirectoryUserImportAuthority{
			GlobalID: "configured-global", GlobalVersion: ^uint64(0) - 1,
			TenantVersion: ^uint64(0) - 1, ActorVersion: ^uint64(0) - 1,
			ActorPolicyNamespace: "configured-directory-policy",
		},
	}
}

func directoryUserImportCodecCommand(t *testing.T, input identity.DirectoryUserImportCommand) identity.Command {
	t.Helper()
	command, err := identity.NewDirectoryUserImportCommand(input)
	if err != nil {
		t.Fatal("directory import command fixture rejected", err)
	}
	return command
}

func TestDirectoryUserImportCodecBindsExactIntent(t *testing.T) {
	input := directoryUserImportCodecInput()
	command := directoryUserImportCodecCommand(t, input)
	key := [32]byte{1}
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal("closed directory import command not encoded", err)
	}
	repeated, err := prepareClaim(command, key)
	if err != nil || !bytes.Equal(claim.canonical, repeated.canonical) || !bytes.Equal(claim.safeFields, repeated.safeFields) {
		t.Fatal("identical command changed canonical intent", err)
	}
	if claim.source == nil || claim.feature != nil || claim.commandID != input.Binding.CommandID || claim.tenant != input.Binding.TenantID || claim.purpose != identity.DirectoryUserImportOperation {
		t.Fatal("kernel import lost its native claim scope")
	}
	if bytes.Contains(claim.canonical, []byte(input.Snapshot.ExternalID)) || bytes.Contains(claim.safeFields, []byte(input.Snapshot.ExternalID)) {
		t.Fatal("raw external identity leaked into journal intent")
	}
	if !bytes.Equal(claim.safeFields, commandSafeFields(input.Binding, nil)) {
		t.Fatal("directory intent changed the safe kernel collision scope")
	}
	rotated, err := prepareClaim(command, [32]byte{2})
	if err != nil || bytes.Equal(claim.canonical, rotated.canonical) || !bytes.Equal(claim.safeFields, rotated.safeFields) {
		t.Fatal("external identity was not independently key-bound", err)
	}
	if _, err := prepareClaim(command, [32]byte{}); err == nil {
		t.Fatal("zero fingerprint key accepted")
	}
	for name, change := range map[string]func(*identity.DirectoryUserImportCommand){
		"external-id": func(c *identity.DirectoryUserImportCommand) { c.Snapshot.ExternalID = "other-private-external-user" },
		"maximum-external-id": func(c *identity.DirectoryUserImportCommand) {
			c.Snapshot.ExternalID = identity.DirectoryExternalID(strings.Repeat("x", 128))
		},
		"source-version": func(c *identity.DirectoryUserImportCommand) { c.Snapshot.SourceVersion++ },
		"user-version":   func(c *identity.DirectoryUserImportCommand) { c.ExpectedUserVersion++ },
		"source-state":   func(c *identity.DirectoryUserImportCommand) { c.Snapshot.State = identity.DirectoryUserSourceTombstone },
		"global-id":      func(c *identity.DirectoryUserImportCommand) { c.Authority.GlobalID = "other-global" },
		"global-version": func(c *identity.DirectoryUserImportCommand) { c.Authority.GlobalVersion++ },
		"tenant-version": func(c *identity.DirectoryUserImportCommand) { c.Authority.TenantVersion++ },
		"actor-version":  func(c *identity.DirectoryUserImportCommand) { c.Authority.ActorVersion++ },
		"actor-policy-namespace": func(c *identity.DirectoryUserImportCommand) {
			c.Authority.ActorPolicyNamespace = "other-directory-policy"
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			change(&changed)
			other, err := prepareClaim(directoryUserImportCodecCommand(t, changed), key)
			if err != nil || bytes.Equal(claim.canonical, other.canonical) || !bytes.Equal(claim.safeFields, other.safeFields) {
				t.Fatal("changed import intent was omitted or leaked into safe scope", err)
			}
		})
	}
	for name, change := range map[string]func(*identity.DirectoryUserImportCommand){
		"tenant": func(c *identity.DirectoryUserImportCommand) {
			c.Binding.TenantID = "other-tenant"
			c.Snapshot.TenantID = c.Binding.TenantID
		},
		"user": func(c *identity.DirectoryUserImportCommand) {
			c.Binding.UserID = "other-user"
			c.Snapshot.UserID = c.Binding.UserID
		},
		"source": func(c *identity.DirectoryUserImportCommand) {
			c.Binding.RecordID = "other-source"
			c.Snapshot.SourceID = identity.DirectorySourceID(c.Binding.RecordID)
		},
		"actor": func(c *identity.DirectoryUserImportCommand) { c.Binding.ActorID = "other-service-account" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := input
			change(&changed)
			other, err := prepareClaim(directoryUserImportCodecCommand(t, changed), key)
			if err != nil || bytes.Equal(claim.canonical, other.canonical) || bytes.Equal(claim.safeFields, other.safeFields) {
				t.Fatal("changed public import scope was omitted", err)
			}
		})
	}
}

func TestDirectoryUserImportJournalRetainsExactResultIntent(t *testing.T) {
	input := directoryUserImportCodecInput()
	input.ExpectedUserVersion = 1
	claim, err := prepareClaim(directoryUserImportCodecCommand(t, input), [32]byte{1})
	if err != nil {
		t.Fatal("directory import claim rejected", err)
	}
	result := identity.CommandResult{
		Binding: input.Binding, Outcome: identity.CommitOutcomeCommitted,
		ExpectedVersion: 1,
		User:            identity.User{ID: input.Binding.UserID, TenantID: input.Binding.TenantID, Status: identity.StatusActive, Version: 1},
		AuditEventID:    "directory-import-audit",
		DirectoryUserImport: &identity.DirectoryUserImportReceipt{
			SourceVersion: input.Snapshot.SourceVersion, State: input.Snapshot.State, Disposition: identity.DirectoryUserImportAdvance,
		},
	}
	wire, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal("directory import result rejected", err)
	}
	got, err := decodeJournalResult(claim, wire)
	if err != nil || !reflect.DeepEqual(got, result) {
		t.Fatal("directory import result changed during journal replay", err)
	}
	if bytes.Contains(wire, []byte(input.Snapshot.ExternalID)) {
		t.Fatal("journal result disclosed the external identity")
	}
	for name, change := range map[string]func(*identity.DirectoryUserImportReceipt){
		"source-version": func(r *identity.DirectoryUserImportReceipt) { r.SourceVersion++ },
		"source-state":   func(r *identity.DirectoryUserImportReceipt) { r.State = identity.DirectoryUserSourceTombstone },
	} {
		t.Run(name, func(t *testing.T) {
			changed := result
			receipt := *result.DirectoryUserImport
			change(&receipt)
			changed.DirectoryUserImport = &receipt
			if receipt.State == identity.DirectoryUserSourceTombstone {
				changed.User.Status = identity.StatusDeleted
			}
			if err := changed.Validate(); err != nil {
				t.Fatal("changed fixture must remain structurally valid", err)
			}
			if _, err := encodeJournalResult(claim, changed); err == nil {
				t.Fatal("receipt for a different source snapshot accepted for persistence")
			}
			bad, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeJournalResult(claim, bad); err == nil {
				t.Fatal("receipt for a different source snapshot accepted for replay")
			}
			observed := claim
			observed.source = nil
			if got, err := decodeJournalResult(observed, bad); err != nil || !reflect.DeepEqual(got, changed) {
				t.Fatal("scope-only observation invented request intent", err)
			}
		})
	}
	for _, disposition := range []identity.DirectoryUserImportDisposition{identity.DirectoryUserImportUnchanged} {
		changed := result
		receipt := *result.DirectoryUserImport
		receipt.Disposition = disposition
		changed.DirectoryUserImport = &receipt
		if _, err := encodeJournalResult(claim, changed); err != nil {
			t.Fatal("storage disposition incorrectly treated as request intent", err)
		}
	}
	result.Outcome, result.ExpectedVersion = identity.CommitOutcomeNotCommitted, 0
	result.User, result.AuditEventID, result.DirectoryUserImport = identity.User{}, "", nil
	if _, err := encodeJournalResult(claim, result); err != nil {
		t.Fatal("noncommitted import result requires an unused receipt", err)
	}
}
