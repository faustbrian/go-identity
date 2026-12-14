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

func TestOAuthDeviceSubjectBoundSessionsRequireSelectedOwner(t *testing.T) {
	for name, features := range map[string]FeatureSet{
		"zero":       {},
		"uncomposed": {state: &storeState{features: &featureState{}}},
		"unselected": {state: &storeState{features: &featureState{composed: true}}},
		"ordinary-device": {state: &storeState{features: &featureState{composed: true,
			oauthDevice: &oauthDeviceState{native: &device.Service{}}}}},
		"missing-native": {state: &storeState{features: &featureState{composed: true,
			oauthDevice: &oauthDeviceState{subjectBoundSessions: true}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := features.OAuthDeviceSubjectBoundSessions(); err == nil {
				t.Fatal("unselected subject-bound issuance exported a handle")
			}
		})
	}
	var zero OAuthDeviceSubjectBoundSessions
	if _, err := zero.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("zero subject-bound handle admitted work")
	}
}

func TestOAuthDeviceSubjectBoundSessionsShareGraphLifetime(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, cancel: cancel, features: &featureState{
		composed: true, timeout: time.Second,
		oauthDevice: &oauthDeviceState{native: &device.Service{}, subjectBoundSessions: true},
	}}
	features := FeatureSet{state: state}
	owner, err := features.OAuthDeviceSubjectBoundSessions()
	if err != nil {
		t.Fatal("selected owner was unavailable before initialization", err)
	}
	if _, err := owner.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("pre-initialization subject-bound handle admitted work")
	}
	state.features.ready = true
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := owner.Authorize(canceled, device.DeviceRequest{}, auth.BearerCredential{}); !errors.Is(err, context.Canceled) {
		t.Fatal("subject-bound handle lost caller cancellation", err)
	}
	state.closed = true
	if _, err := owner.Authorize(t.Context(), device.DeviceRequest{}, auth.BearerCredential{}); err == nil {
		t.Fatal("retained subject-bound handle admitted work after close")
	}
	if _, err := features.OAuthDeviceSubjectBoundSessions(); err == nil {
		t.Fatal("closed graph exported a subject-bound handle")
	}
	if state.active != 0 {
		t.Fatal("denied subject-bound work retained a lifetime slot")
	}
}

func TestOAuthDeviceSubjectBoundSessionsRedactRuntimeCustody(t *testing.T) {
	var owner OAuthDeviceSubjectBoundSessions
	if got := fmt.Sprintf("%+v", owner); got != "reference.OAuthDeviceSubjectBoundSessions(redacted)" {
		t.Fatal("subject-bound handle formatting disclosed runtime state")
	}
	if _, err := json.Marshal(owner); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("subject-bound handle permitted implicit JSON export")
	}
	if _, err := owner.MarshalText(); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("subject-bound handle permitted implicit text export")
	}
}
