package postgres

import (
	"testing"

	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestEmailLifecycleExportPortRejectsUnboundWork(t *testing.T) {
	if _, err := NewExportLifecycleContributor(kernel.EmailExportLifecycleWork{}); err == nil {
		t.Fatal("zero Work fabricated typed export port")
	}
	var owner *ExportLifecycleContributor
	var port email.LifecycleCheckpointContributor = owner
	if result, err := port.ContributeLifecycle(t.Context(), email.LifecycleCheckpointCommand{}); err == nil || result.ContentDigest != ([32]byte{}) || result.Acknowledgement.Valid() {
		t.Fatal("zero owner granted completion")
	}
	if _, err := (ExportLifecycleDispatcher{}).ContributeEmailLifecycleExport(t.Context(), kernel.EmailExportLifecycleWork{}); err == nil {
		t.Fatal("zero native callback staged a fragment")
	}
}
