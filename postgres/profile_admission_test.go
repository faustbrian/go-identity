package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestProfileAdmissionRejectsZeroAndRetainedWork(t *testing.T) {
	var w ProfileAdmissionWork
	if _, _, err := w.Command(); err == nil {
		t.Fatal("zero admission exposed command")
	}
	if _, err := w.Query(context.Background(), "SELECT 1"); err == nil {
		t.Fatal("zero admission queried storage")
	}
	if _, err := w.DatabaseTime(context.Background()); err == nil {
		t.Fatal("zero admission sampled clock")
	}
	state := &profileAdmissionState{command: identity.ProfileUpdateCommand{ExpectedVersion: 1}}
	w = ProfileAdmissionWork{state: state}
	if _, _, err := w.Command(); err == nil {
		t.Fatal("retained admission exposed command")
	}
}
