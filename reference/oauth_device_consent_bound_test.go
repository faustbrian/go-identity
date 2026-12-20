package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-oauth-server/device"
)

func TestOAuthDeviceConsentBoundSessionsRequireSelectedOwner(t *testing.T) {
	for name, features := range map[string]FeatureSet{
		"zero":            {},
		"uncomposed":      {state: &storeState{features: &featureState{}}},
		"unselected":      {state: &storeState{features: &featureState{composed: true}}},
		"ordinary-device": {state: &storeState{features: &featureState{composed: true, oauthDevice: &oauthDeviceState{native: &device.Service{}}}}},
		"subject-only":    {state: &storeState{features: &featureState{composed: true, oauthDevice: &oauthDeviceState{native: &device.Service{}, subjectBoundSessions: true}}}},
		"missing-native":  {state: &storeState{features: &featureState{composed: true, oauthDevice: &oauthDeviceState{consentBoundSessions: true}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := features.OAuthDeviceConsentBoundSessions(); err == nil {
				t.Fatal("unselected consent prebinding exported a handle")
			}
		})
	}
	var zero OAuthDeviceConsentBoundSessions
	if _, err := zero.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("zero consent-bound handle admitted work")
	}
}

func TestOAuthDeviceConsentBoundSessionsShareGraphLifetime(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, cancel: cancel, features: &featureState{
		composed: true, timeout: time.Second,
		oauthDevice: &oauthDeviceState{native: &device.Service{}, consentBoundSessions: true},
	}}
	features := FeatureSet{state: state}
	owner, err := features.OAuthDeviceConsentBoundSessions()
	if err != nil {
		t.Fatal("selected consent-bound handle unavailable before initialization", err)
	}
	if _, err := owner.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("pre-initialization consent-bound handle admitted work")
	}
	state.features.ready = true
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := owner.Authorize(canceled, device.DeviceRequest{}, auth.BearerCredential{}); !errors.Is(err, context.Canceled) {
		t.Fatal("consent-bound handle lost caller cancellation", err)
	}
	state.closed = true
	if _, err := owner.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("retained consent-bound handle admitted work after close")
	}
	if _, err := features.OAuthDeviceConsentBoundSessions(); err == nil || state.active != 0 {
		t.Fatal("closed graph exported consent-bound custody or retained work")
	}
}

func TestOAuthDeviceConsentBoundSessionsRedactRuntimeCustody(t *testing.T) {
	var owner OAuthDeviceConsentBoundSessions
	if got := fmt.Sprintf("%+v", owner); got != "reference.OAuthDeviceConsentBoundSessions(redacted)" {
		t.Fatal("consent-bound handle formatting disclosed runtime state")
	}
	if _, err := json.Marshal(owner); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("consent-bound handle permitted implicit JSON export")
	}
	if _, err := owner.MarshalText(); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("consent-bound handle permitted implicit text export")
	}
}
