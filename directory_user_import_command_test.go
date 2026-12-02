package identity

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

func directoryImportSpec() DirectoryUserImportCommand {
	return DirectoryUserImportCommand{
		Binding: CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
			ActorID: "importer-a", ActorKind: authorization.SubjectServiceAccount,
			OperationID: DirectoryUserImportOperation, PolicyID: "import-policy", PolicyVersion: 1,
			SchemaID: DirectoryUserImportSchema, SchemaVersion: 1, CorrelationID: "correlation-a", RecordID: "directory-a",
		},
		Snapshot: DirectoryUserImportSnapshot{
			TenantID: "tenant-a", SourceID: "directory-a", ExternalID: "private-external-key",
			UserID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: 41, State: DirectoryUserSourcePresent,
		},
		Authority: DirectoryUserImportAuthority{GlobalID: "global-a", ActorPolicyNamespace: "directory-importers", GlobalVersion: 2, TenantVersion: 3, ActorVersion: 4},
	}
}

func TestDirectoryUserImportCannotBorrowFeatureAuthority(t *testing.T) {
	descriptor := FeatureOperation{
		Owner: "directory", OperationID: "identity.directory.user-import",
		SchemaID: "identity.directory.user-import.v1", SchemaVersion: 1,
		RecordRequirement: FeatureRecordRequired,
	}
	if descriptor.Validate() == nil {
		t.Fatal("kernel directory import accepted as a feature operation")
	}
}

func TestDirectoryUserImportCommandRejectsUnsupportedScopeAndMissingAuthority(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*DirectoryUserImportCommand)
	}{
		{"command identity", func(s *DirectoryUserImportCommand) { s.Binding.CommandID = "bad" }},
		{"tenant mismatch", func(s *DirectoryUserImportCommand) { s.Binding.TenantID = "tenant-b" }},
		{"user mismatch", func(s *DirectoryUserImportCommand) { s.Binding.UserID = "user-b" }},
		{"source mismatch", func(s *DirectoryUserImportCommand) { s.Binding.RecordID = "directory-b" }},
		{"external key is not source", func(s *DirectoryUserImportCommand) { s.Binding.RecordID = string(s.Snapshot.ExternalID) }},
		{"anonymous target", func(s *DirectoryUserImportCommand) { s.Binding.AnonymousFlowID = "flow-a" }},
		{"human actor", func(s *DirectoryUserImportCommand) { s.Binding.ActorKind = authorization.SubjectUser }},
		{"API key actor", func(s *DirectoryUserImportCommand) { s.Binding.ActorKind = authorization.SubjectAPIKey }},
		{"missing actor", func(s *DirectoryUserImportCommand) { s.Binding.ActorID = "" }},
		{"other operation", func(s *DirectoryUserImportCommand) { s.Binding.OperationID = "identity.user.update-admin" }},
		{"other schema", func(s *DirectoryUserImportCommand) { s.Binding.SchemaID += "-other" }},
		{"zero schema version", func(s *DirectoryUserImportCommand) { s.Binding.SchemaVersion = 0 }},
		{"future schema version", func(s *DirectoryUserImportCommand) { s.Binding.SchemaVersion = 2 }},
		{"missing policy", func(s *DirectoryUserImportCommand) { s.Binding.PolicyID = "" }},
		{"zero policy version", func(s *DirectoryUserImportCommand) { s.Binding.PolicyVersion = 0 }},
		{"missing correlation", func(s *DirectoryUserImportCommand) { s.Binding.CorrelationID = "" }},
		{"link mode", func(s *DirectoryUserImportCommand) { s.Binding.LinkMode = AccountLinkExplicit }},
		{"missing global authority", func(s *DirectoryUserImportCommand) { s.Authority.GlobalID = "" }},
		{"invalid global authority", func(s *DirectoryUserImportCommand) { s.Authority.GlobalID = "global\n" }},
		{"missing actor policy namespace", func(s *DirectoryUserImportCommand) { s.Authority.ActorPolicyNamespace = "" }},
		{"zero global version", func(s *DirectoryUserImportCommand) { s.Authority.GlobalVersion = 0 }},
		{"zero tenant version", func(s *DirectoryUserImportCommand) { s.Authority.TenantVersion = 0 }},
		{"zero actor version", func(s *DirectoryUserImportCommand) { s.Authority.ActorVersion = 0 }},
		{"invalid source", func(s *DirectoryUserImportCommand) { s.Snapshot.SourceID = "bad source" }},
		{"invalid external key", func(s *DirectoryUserImportCommand) { s.Snapshot.ExternalID = "bad\nkey" }},
		{"missing source version", func(s *DirectoryUserImportCommand) { s.Snapshot.SourceVersion = 0 }},
		{"invalid source state", func(s *DirectoryUserImportCommand) { s.Snapshot.State = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := directoryImportSpec()
			tc.edit(&spec)
			command, err := NewDirectoryUserImportCommand(spec)
			if err == nil || command != (Command{}) {
				t.Fatal("unsupported import scope or absent authority accepted")
			}
			if strings.Contains(err.Error(), "private-external-key") {
				t.Fatal("invalid command exposed the external identity")
			}
		})
	}
}

func TestDirectoryUserImportCommandIsClosedAndRetainsExactInput(t *testing.T) {
	spec := directoryImportSpec()
	spec.Authority.GlobalVersion = ^uint64(0)
	spec.Snapshot.SourceVersion = ^uint64(0)
	command, err := NewDirectoryUserImportCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := spec
	spec.Snapshot.ExternalID = "replacement"
	got, ok := command.ImportDirectoryUser()
	if !ok || got != want {
		t.Fatal("command did not preserve the exact import")
	}
	got.Authority.ActorVersion++
	got.Snapshot.ExternalID = "replacement"
	if retained, ok := command.ImportDirectoryUser(); !ok || retained != want {
		t.Fatal("adapter projection changed retained intent")
	}
	if _, ok := command.Feature(); ok {
		t.Fatal("directory import became a feature command")
	}
	if _, ok := (Command{}).ImportDirectoryUser(); ok {
		t.Fatal("zero command became an import")
	}
	for _, mixed := range []Command{
		{directoryUserImport: &want, create: &CreateUserCommand{}},
		{directoryUserImport: &want, feature: &featureCommandState{}},
		{directoryUserImport: &want, privacy: &PrivacyExportRequestCommand{}},
	} {
		if _, ok := mixed.ImportDirectoryUser(); ok {
			t.Fatal("mixed command accepted as an import")
		}
		if _, ok := mixed.Feature(); ok {
			t.Fatal("mixed import accepted as a feature")
		}
		if _, ok := mixed.CreateUser(); ok {
			t.Fatal("mixed import accepted as creation")
		}
	}
	for _, value := range []any{command, want} {
		if strings.Contains(fmt.Sprintf("%#v", value), string(want.Snapshot.ExternalID)) {
			t.Fatal("diagnostics exposed external identity")
		}
	}
	if _, err := json.Marshal(command); err == nil {
		t.Fatal("opaque command serialized")
	}
}

func directoryImportResult() CommandResult {
	spec := directoryImportSpec()
	return CommandResult{
		Binding: spec.Binding, Outcome: CommitOutcomeCommitted,
		User:                User{ID: spec.Binding.UserID, TenantID: spec.Binding.TenantID, Status: StatusActive, Version: 1},
		AuditEventID:        "audit-a",
		DirectoryUserImport: &DirectoryUserImportReceipt{SourceVersion: 41, State: DirectoryUserSourcePresent, Disposition: DirectoryUserImportInsert},
	}
}

func TestDirectoryUserImportReceiptSeparatesSourceAndLocalVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*CommandResult)
	}{
		{"new user", func(*CommandResult) {}},
		{"source advance leaves local version", func(r *CommandResult) {
			r.ExpectedVersion, r.User.Version = 9, 9
			r.DirectoryUserImport.Disposition = DirectoryUserImportAdvance
		}},
		{"source replay leaves local version", func(r *CommandResult) {
			r.ExpectedVersion, r.User.Version = ^uint64(0), ^uint64(0)
			r.DirectoryUserImport.SourceVersion = ^uint64(0)
			r.DirectoryUserImport.Disposition = DirectoryUserImportUnchanged
		}},
		{"terminal deleted", func(r *CommandResult) {
			r.User.Status = StatusDeleted
			r.DirectoryUserImport.State = DirectoryUserSourceTombstone
		}},
		{"terminal anonymized", func(r *CommandResult) {
			r.ExpectedVersion, r.User.Version, r.User.Status = 7, 7, StatusAnonymized
			r.DirectoryUserImport.State = DirectoryUserSourceTombstone
			r.DirectoryUserImport.Disposition = DirectoryUserImportAdvance
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := directoryImportResult()
			tc.edit(&result)
			if err := result.Validate(); err != nil {
				t.Fatal("valid immutable import receipt rejected", err)
			}
		})
	}
}

func TestDirectoryUserImportReceiptRejectsMixedVariantsAndInvalidLocalState(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*CommandResult)
	}{
		{"missing receipt", func(r *CommandResult) { r.DirectoryUserImport = nil }},
		{"wrong operation", func(r *CommandResult) { r.Binding.OperationID = "identity.user.create"; r.Binding.RecordID = "" }},
		{"wrong schema", func(r *CommandResult) { r.Binding.SchemaID = "schema-other" }},
		{"wrong schema version", func(r *CommandResult) { r.Binding.SchemaVersion++ }},
		{"human actor", func(r *CommandResult) { r.Binding.ActorKind = authorization.SubjectUser }},
		{"no audit", func(r *CommandResult) { r.AuditEventID = "" }},
		{"missing user", func(r *CommandResult) { r.User = User{} }},
		{"wrong user", func(r *CommandResult) { r.User.ID = "other" }},
		{"wrong tenant", func(r *CommandResult) { r.User.TenantID = "other" }},
		{"zero source version", func(r *CommandResult) { r.DirectoryUserImport.SourceVersion = 0 }},
		{"invalid state", func(r *CommandResult) { r.DirectoryUserImport.State = 255 }},
		{"invalid disposition", func(r *CommandResult) { r.DirectoryUserImport.Disposition = 255 }},
		{"present does not unban", func(r *CommandResult) { r.User.Status = StatusBanned }},
		{"present does not restore", func(r *CommandResult) { r.User.Status = StatusSuspended }},
		{"present is not deleted", func(r *CommandResult) { r.User.Status = StatusDeleted }},
		{"tombstone is not active", func(r *CommandResult) { r.DirectoryUserImport.State = DirectoryUserSourceTombstone }},
		{"first local version is one", func(r *CommandResult) { r.User.Version = 41 }},
		{"insertion does not adopt a local user", func(r *CommandResult) { r.ExpectedVersion, r.User.Version = 9, 9 }},
		{"advance cannot insert local user", func(r *CommandResult) { r.DirectoryUserImport.Disposition = DirectoryUserImportAdvance }},
		{"replay cannot insert local user", func(r *CommandResult) { r.DirectoryUserImport.Disposition = DirectoryUserImportUnchanged }},
		{"mapping import cannot mutate local user", func(r *CommandResult) { r.ExpectedVersion, r.User.Version = 1, 2 }},
		{"profile", func(r *CommandResult) { r.Profile = &UserProfile{} }},
		{"revocation", func(r *CommandResult) { r.Revocation = &RevocationOutcome{} }},
		{"unlink", func(r *CommandResult) { r.Unlink = &AccountUnlinkReceipt{} }},
		{"link", func(r *CommandResult) { r.Link = &AccountLinkReceipt{} }},
		{"identifier", func(r *CommandResult) { r.Identifier = &IdentifierReceipt{} }},
		{"feature", func(r *CommandResult) { r.Feature = &FeatureReceipt{} }},
		{"privacy", func(r *CommandResult) { r.PrivacyExport = &PrivacyExportRequestReceipt{} }},
		{"cascade", func(r *CommandResult) { r.Cascade = &LifecycleCascadeAdmission{} }},
		{"retry delay", func(r *CommandResult) { r.RetryAfter = time.Second }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := directoryImportResult()
			tc.edit(&result)
			if result.Validate() == nil {
				t.Fatal("invalid or mixed import result accepted")
			}
		})
	}
}

func TestDirectoryUserImportNoncommittedReceiptHasNoPayload(t *testing.T) {
	for _, outcome := range []CommitOutcome{CommitOutcomeNotCommitted, CommitOutcomeUnknown, CommitOutcomeConflict, CommitOutcomeInProgress} {
		r := CommandResult{Binding: directoryImportSpec().Binding, Outcome: outcome}
		if outcome == CommitOutcomeInProgress {
			r.RetryAfter = time.Second
		}
		if r.Validate() != nil {
			t.Fatal("valid noncommitted import rejected")
		}
		r.DirectoryUserImport = directoryImportResult().DirectoryUserImport
		if r.Validate() == nil {
			t.Fatal("noncommitted import retained source receipt")
		}
	}
	data, err := json.Marshal(directoryImportResult())
	if err != nil || strings.Contains(string(data), "private-external-key") || strings.Contains(string(data), "Authority") {
		t.Fatal("import receipt serialized external key or authority", err)
	}
	legacy := CommandResult{}
	data, err = json.Marshal(legacy)
	if err != nil || strings.Contains(string(data), "DirectoryUserImport") {
		t.Fatal("nil import branch changed historical receipt JSON", err)
	}
}
