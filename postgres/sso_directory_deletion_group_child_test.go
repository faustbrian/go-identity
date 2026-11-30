package postgres

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestSSODirectoryDeletionCommittedGroupChildFields(t *testing.T) {
	scope := SSODirectoryDeletionCommittedGroupChildScope{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", UserID: "target-user",
		GrantRecordID: strings.Repeat("a", 64), BatchCommitment: [32]byte{2},
	}
	fields, err := scope.Fields()
	if err != nil || len(fields) != 4 {
		t.Fatal("selected child did not bind four immutable fields", err)
	}
	fieldsByName := make(map[string]identity.FeatureValue, len(fields))
	for _, field := range fields {
		fieldsByName[field.Name] = field.Value
	}
	for name, value := range map[string]string{
		"directory.cleanup.original-command": string(scope.CommandID),
		"directory.cleanup.original-user":    string(scope.UserID),
		"directory.cleanup.original-grant":   scope.GrantRecordID,
	} {
		if actual := fieldsByName[name]; actual.Kind != identity.FeatureText || actual.Text != value {
			t.Fatal("child text field lost its exact value", name)
		}
	}
	batch := fieldsByName["directory.cleanup.original-batch"]
	if batch.Kind != identity.FeatureBytes || !bytes.Equal(batch.Bytes, scope.BatchCommitment[:]) {
		t.Fatal("child batch field lost its binary commitment")
	}
	batch.Bytes[0] = 1
	again, err := scope.Fields()
	if err != nil || !slices.ContainsFunc(again, func(field identity.FeatureField) bool {
		return field.Name == "directory.cleanup.original-batch" && bytes.Equal(field.Value.Bytes, scope.BatchCommitment[:])
	}) {
		t.Fatal("mutable field bytes altered the original scope", err)
	}
	for _, mutate := range []func(*SSODirectoryDeletionCommittedGroupChildScope){
		func(s *SSODirectoryDeletionCommittedGroupChildScope) { s.CommandID = "invalid" },
		func(s *SSODirectoryDeletionCommittedGroupChildScope) { s.UserID = "" },
		func(s *SSODirectoryDeletionCommittedGroupChildScope) { s.GrantRecordID = strings.Repeat("A", 64) },
		func(s *SSODirectoryDeletionCommittedGroupChildScope) { s.BatchCommitment = [32]byte{} },
	} {
		invalid := scope
		mutate(&invalid)
		if result, err := invalid.Fields(); result != nil || err == nil {
			t.Fatal("invalid child scope returned command fields")
		}
	}
}

func TestSSODirectoryDeletionCommittedGroupChildRequiresWork(t *testing.T) {
	var work Work
	result, err := work.SSODirectoryDeletionCommittedGroupChild(t.Context(), nil, identity.Command{}, SSODirectoryDeletionCommittedGroupChildScope{})
	if err == nil || result != (identity.CommandResult{}) {
		t.Fatal("original history became available outside registered cleanup Work")
	}
}
