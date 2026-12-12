package passwordpostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Match the optional kernel seam without requiring its implementation module
// to have been integrated into this independently prepared owner candidate.
type phoneResetSubjectPreparer interface {
	PreparePhonePasswordResetRequestKey(context.Context, kernel.RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, identity.UserID, error)
}

func TestPhoneResetKeyPreparationSubjectRequiresCompleteOwner(t *testing.T) {
	for _, phase := range []*phoneResetKeyPhase{nil, {}, {service: &phoneResetRequestService{}}} {
		owner, ok := any(phase).(phoneResetSubjectPreparer)
		if !ok {
			t.Fatal("native phone preparer does not expose subject from the same preparation")
		}
		for _, ctx := range []context.Context{nil, t.Context()} {
			wire, subject, err := owner.PreparePhonePasswordResetRequestKey(ctx, kernel.RequestKeyPreparationBinding{}, identity.RequestIntent{})
			if !errors.Is(err, password.ErrPasswordWork) || len(wire) != 0 || subject != "" {
				t.Fatal("incomplete native owner exposed preparation custody or a subject", err)
			}
		}
	}
}

func TestPhoneResetKeyPreparationSubjectPreservesCancellation(t *testing.T) {
	phase := &phoneResetKeyPhase{service: &phoneResetRequestService{}}
	owner, ok := any(phase).(phoneResetSubjectPreparer)
	if !ok {
		t.Fatal("native phone preparer does not expose subject from the same preparation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	wire, subject, err := owner.PreparePhonePasswordResetRequestKey(ctx, kernel.RequestKeyPreparationBinding{}, identity.RequestIntent{})
	if !errors.Is(err, context.Canceled) || len(wire) != 0 || subject != "" {
		t.Fatal("cancelled preparation returned custody or replaced the context failure", err)
	}
}

func TestPhoneResetKeyPreparationSubjectRejectsForeignRequestBinding(t *testing.T) {
	request := phoneResetLocaleIntentRequest(t)
	service := &phoneResetRequestService{
		primary: &SigninService{}, source: &phonePasswordRecoverySource{},
		c: PhonePasswordResetRequestConfig{RequestKeys: kernel.RequestKeyConfig{Namespace: "phone-reset-input", Policy: kernel.CommandQueryPolicy{PolicyVersion: 3}}},
	}
	phase := &phoneResetKeyPhase{service: service, request: request}
	owner, ok := any(phase).(phoneResetSubjectPreparer)
	if !ok {
		t.Fatal("native phone preparer does not expose subject from the same preparation")
	}
	binding := kernel.RequestKeyPreparationBinding{
		Namespace: "phone-reset-input", PolicyVersion: 3, IntentDigest: [32]byte{1},
		Admission: kernel.RequestKeyAdmission{CommandID: "BgYGBgYGBgYGBgYGBgYGBg", FingerprintKeyVersion: 1},
		Scope:     kernel.RequestKeyScope{TenantID: request.TenantID, ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOperation().OperationID},
		Feature:   kernel.FeatureRegistration{Contributor: phoneVerificationDescriptor(), Operation: phoneResetRequestOperation()},
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name   string
		change func(*kernel.RequestKeyPreparationBinding)
	}{
		{"tenant", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.TenantID = "other-tenant" }},
		{"actor", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorID = "other-service" }},
		{"actor kind", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.ActorKind = authorization.SubjectUser }},
		{"method", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.Method = "PATCH" }},
		{"route", func(k *kernel.RequestKeyPreparationBinding) { k.Scope.RouteID = "identity.password.reset-request" }},
		{"owner", func(k *kernel.RequestKeyPreparationBinding) {
			k.Feature.Contributor.Owner = "identity/password/postgres"
		}},
		{"schema", func(k *kernel.RequestKeyPreparationBinding) { k.Feature.Operation.SchemaID = "other-schema" }},
		{"missing command", func(k *kernel.RequestKeyPreparationBinding) { k.Admission.CommandID = "" }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			other := binding
			variant.change(&other)
			// The concrete source has no pool. Reaching it would panic rather
			// than manufacture a successful recipient for this unit boundary.
			wire, subject, err := owner.PreparePhonePasswordResetRequestKey(t.Context(), other, intent)
			if !errors.Is(err, password.ErrPasswordWork) || len(wire) != 0 || subject != "" {
				t.Fatal("foreign binding reached source selection or exposed custody", err)
			}
			switch variant.name {
			case "method", "route", "owner", "schema":
				legacyWire, legacyErr := phase.PrepareRequestKey(t.Context(), other, intent)
				if !errors.Is(legacyErr, password.ErrPasswordWork) || len(legacyWire) != 0 {
					t.Fatal("legacy binding rejection changed or exposed custody", legacyErr)
				}
			}
		})
	}
}
