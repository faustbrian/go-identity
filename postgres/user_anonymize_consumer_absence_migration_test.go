package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestUserAnonymizeConsumerAbsenceMigrationShape(t *testing.T) {
	if _, err := (UserAnonymizeConsumerAbsenceMigrationSource{Version: 2, ValidationVersion: 2}).Load(context.Background()); err == nil {
		t.Fatal("validation must follow the expansion")
	}
	steps, err := (UserAnonymizeConsumerAbsenceMigrationSource{Version: 1, ValidationVersion: 2}).Load(context.Background())
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	expand, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{"lock_timeout='2s'", "not the original required pair", "ADD COLUMN absence_reason", "DROP NOT NULL", "IS TRUE) NOT VALID"} {
		if !strings.Contains(expand, want) {
			t.Fatal("expansion lacks", want)
		}
	}
	if !strings.Contains(validate, "lock_timeout='2s'") || !strings.Contains(validate, "VALIDATE CONSTRAINT user_anonymize_consumer_applications_absence") {
		t.Fatal("validation step shape")
	}
}
