package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestCreationRecoveryDeadlineConfiguration(t *testing.T) {
	alert := func(context.Context, CreationRecoveryAlert) error { return nil }
	for _, age := range []time.Duration{0, -time.Second, time.Nanosecond} {
		if validCreationRecoveryDeadline(CreationRecoveryDeadlineConfig{MaximumAge: age, Alert: alert}) {
			t.Fatal("invalid recovery deadline admitted")
		}
	}
	if validCreationRecoveryDeadline(CreationRecoveryDeadlineConfig{MaximumAge: time.Second}) {
		t.Fatal("deadline without operator alert admitted")
	}
	if !validCreationRecoveryDeadline(CreationRecoveryDeadlineConfig{MaximumAge: time.Microsecond, Alert: alert}) {
		t.Fatal("bounded recovery deadline rejected")
	}
}

func TestCreationRecoveryAlertBoundaryAndRedaction(t *testing.T) {
	created := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	binding := codecBinding()
	for _, elapsed := range []time.Duration{time.Second - time.Microsecond, time.Second, time.Second + time.Microsecond} {
		alert, due, err := creationRecoveryDeadlineAlert(binding, created, created.Add(elapsed), time.Second)
		if err != nil || due != (elapsed >= time.Second) {
			t.Fatal("deadline boundary changed", elapsed, due, err)
		}
		if due && (alert.CommandID != binding.CommandID || alert.TenantID != binding.TenantID || alert.StartedAt != created || alert.Deadline != created.Add(time.Second) || alert.ObservedAt != created.Add(elapsed)) {
			t.Fatal("alert lost original command or primary time")
		}
		if due && (strings.Contains(fmt.Sprintf("%#v", alert), string(binding.CommandID)) || strings.Contains(fmt.Sprintf("%+v", alert), string(binding.TenantID))) {
			t.Fatal("alert exposed command correlation in diagnostics")
		}
		if due {
			if data, err := json.Marshal(alert); err == nil || len(data) != 0 {
				t.Fatal("alert serialized command correlation")
			}
		}
	}
	for _, times := range [][2]time.Time{{{}, created}, {created, {}}, {created, created.Add(-time.Second)}} {
		if _, _, err := creationRecoveryDeadlineAlert(binding, times[0], times[1], time.Second); err == nil {
			t.Fatal("invalid primary chronology admitted")
		}
	}
}

func TestCreationRecoveryAlertFailureIsRedacted(t *testing.T) {
	for _, callback := range []func(context.Context, CreationRecoveryAlert) error{
		func(context.Context, CreationRecoveryAlert) error { return errors.New("private alert diagnostic") },
		func(context.Context, CreationRecoveryAlert) error { panic("private alert diagnostic") },
	} {
		err := invokeCreationRecoveryAlert(context.Background(), callback, CreationRecoveryAlert{})
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || strings.Contains(err.Error(), "private") {
			t.Fatal("alert failure escaped redaction")
		}
	}
}
