package reference

import (
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPasswordReauthenticationRecordOriginsUsesSeparateNativeHistory(t *testing.T) {
	history, err := (passwordReauthenticationRecordOriginIndexSource{}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("native index must be prepared and tracked separately from Reference cutover", err)
	}
	step := history[0]
	if step.Version() != 88 || step.Name() != "identity_password_user_anonymize_reauthentication_record_origins_index" || step.TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("selected native origin index lost its identity or concurrent transaction mode")
	}
	if worker, err := (FeatureSet{}).UserAnonymizationPasswordReauthenticationRecords(); err == nil || worker != nil {
		t.Fatal("unselected graph exposed a reauthentication worker")
	}
}
