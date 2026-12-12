package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDeviceCompletionLookupUsesOnlyScopedDigestsAndRetainedVersions(t *testing.T) {
	state, _ := deviceCompletionFixture(t)
	key, _ := session.NewTrustedDeviceLookupKey(2, []byte("fixture-new-independent-device-key-v2"))
	state.engine.config.LookupKeys[2] = key
	statement, args, err := state.engine.completionLookup(state.binding.Command.TenantID, "user", state.input.Token)
	if err != nil || statement == "" || len(args) != 8 || args[4] != int64(1) || args[6] != int64(2) {
		t.Fatal("retained key point lookups lost", err)
	}
	first := args[5].([]byte)
	if len(first) != 32 || reflect.DeepEqual(first, args[7]) {
		t.Fatal("retained keys did not produce independent digest projections")
	}
	_, foreign, err := state.engine.completionLookup(state.binding.Command.TenantID, "another-user", state.input.Token)
	if err != nil || reflect.DeepEqual(first, foreign[5]) {
		t.Fatal("lookup failed to bind verified subject", err)
	}
	if _, _, err := state.engine.completionLookup("", "user", state.input.Token); err == nil {
		t.Fatal("missing tenant admitted")
	}
	if _, _, err := state.engine.completionLookup(state.binding.Command.TenantID, "user", session.Token{}); err == nil {
		t.Fatal("metadata substituted credential possession")
	}
}

func TestTrustedDeviceCompletionReaderRequiresOwnedPoolAndCancellation(t *testing.T) {
	state, _ := deviceCompletionFixture(t)
	if _, err := state.engine.ReadTrustedDeviceCompletion(t.Context(), nil, state.binding.Command.TenantID, "user", state.input.Token); err == nil {
		t.Fatal("unowned database read admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := state.engine.ReadTrustedDeviceCompletion(ctx, nil, state.binding.Command.TenantID, "user", state.input.Token); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}
