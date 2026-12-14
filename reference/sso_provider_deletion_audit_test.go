package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyDeletionAuditPolicy struct{ operator string }

func (*selectionOnlyDeletionAuditPolicy) ObserveProviderDeleteAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	panic("configuration or unavailable graph must not evaluate audit operator authority")
}

func deletionAuditSelection(t *testing.T) (SSOProviderDeletionAuditConfiguration, *ssoProviderDeletionState) {
	t.Helper()
	_, scope := providerDeletionSelectionConfiguration()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71})
	if err != nil {
		t.Fatal(err)
	}
	retained, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	return SSOProviderDeletionAuditConfiguration{
		AcknowledgementPolicy: &selectionOnlyDeletionAuditPolicy{operator: "audit"},
		ApplicationPolicy:     &selectionOnlyDeletionAuditPolicy{operator: "sso"},
		Signing: ssopg.ProviderDeletionAuditAcknowledgementConfig{CurrentKeyVersion: 7,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key, 6: retained}},
	}, &ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}
}

func TestSSOProviderDeletionAuditRequiresOriginalOwnerAndExplicitPolicies(t *testing.T) {
	if selected, err := composeSSOProviderDeletionAudit(nil, nil); err != nil || selected != nil {
		t.Fatal("default composition acquired audit deletion authority", err)
	}
	configuration, owner := deletionAuditSelection(t)
	selected, err := composeSSOProviderDeletionAudit(&configuration, owner)
	if err != nil || selected == nil || selected.owner != owner {
		t.Fatal("explicit audit selection did not preserve its existing deletion owner", err)
	}
	for _, missing := range []string{"owner", "acknowledgement-policy", "typed-nil-acknowledgement-policy", "application-policy", "typed-nil-application-policy", "current-version", "current-key", "retained-key", "retained-version", "too-many-keys"} {
		t.Run(missing, func(t *testing.T) {
			configuration, owner := deletionAuditSelection(t)
			switch missing {
			case "owner":
				owner = nil
			case "acknowledgement-policy":
				configuration.AcknowledgementPolicy = nil
			case "typed-nil-acknowledgement-policy":
				configuration.AcknowledgementPolicy = (*selectionOnlyDeletionAuditPolicy)(nil)
			case "application-policy":
				configuration.ApplicationPolicy = nil
			case "typed-nil-application-policy":
				configuration.ApplicationPolicy = (*selectionOnlyDeletionAuditPolicy)(nil)
			case "current-version":
				configuration.Signing.CurrentKeyVersion = 0
			case "current-key":
				delete(configuration.Signing.Keys, 7)
			case "retained-key":
				configuration.Signing.Keys[6] = identity.LifecycleAcknowledgementEvidenceKey{}
			case "retained-version":
				configuration.Signing.Keys[0] = configuration.Signing.Keys[6]
			case "too-many-keys":
				for version := uint32(1); version <= 65; version++ {
					key, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{0x51})
					if err != nil {
						t.Fatal(err)
					}
					configuration.Signing.Keys[version] = key
				}
			}
			selected, err := composeSSOProviderDeletionAudit(&configuration, owner)
			if selected != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete audit authority or signing custody was selected", err)
			}
		})
	}
}

func TestSSOProviderDeletionAuditSnapshotsSigningAndTrustedPolicies(t *testing.T) {
	configuration, owner := deletionAuditSelection(t)
	originalAck, originalApply := configuration.AcknowledgementPolicy, configuration.ApplicationPolicy
	current, retained := configuration.Signing.Keys[7], configuration.Signing.Keys[6]
	selected, err := composeSSOProviderDeletionAudit(&configuration, owner)
	if err != nil {
		t.Fatal(err)
	}
	configuration.AcknowledgementPolicy = &selectionOnlyDeletionAuditPolicy{operator: "different-audit"}
	configuration.ApplicationPolicy = &selectionOnlyDeletionAuditPolicy{operator: "different-sso"}
	configuration.Signing.CurrentKeyVersion = 6
	configuration.Signing.Keys[7] = retained
	delete(configuration.Signing.Keys, 6)
	if selected.owner != owner || selected.config.AcknowledgementPolicy != originalAck || selected.config.ApplicationPolicy != originalApply ||
		selected.config.Signing.CurrentKeyVersion != 7 || selected.config.Signing.Keys[7] != current || selected.config.Signing.Keys[6] != retained || len(selected.config.Signing.Keys) != 2 {
		t.Fatal("caller edits replaced selected operator policies or original receipt verification keys")
	}
}

// The consumer receives only the two typed audit operations, not the private
// native ProviderService used to compose a fresh operator per invocation.
type deletionAuditPort interface {
	Acknowledge(context.Context, SSOProviderDeletionAuditRequest) (ssopg.ProviderDeletionAuditAcknowledgementResult, error)
	Apply(context.Context, SSOProviderDeletionAuditRequest) (ssopg.ProviderDeletionAuditConsumerApplicationResult, error)
}

var _ deletionAuditPort = (*SSOProviderDeletionAuditService)(nil)

func TestSSOProviderDeletionAuditTypedHandleEnforcesGraphLifetime(t *testing.T) {
	for _, state := range []*storeState{nil, {}, {features: &featureState{}}, {features: &featureState{composed: true}},
		{closed: true, features: &featureState{composed: true, ssoProviderDeletionAudit: &ssoProviderDeletionAuditState{}}}} {
		var handle *SSOProviderDeletionAuditService
		handle, err := (FeatureSet{state: state}).SSOProviderDeletionAudit()
		if handle != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("default, unselected or closed graph exposed an audit port", err)
		}
	}
	configuration, owner := deletionAuditSelection(t)
	selected, err := composeSSOProviderDeletionAudit(&configuration, owner)
	if err != nil {
		t.Fatal(err)
	}
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}, "other-known": {}},
		features: &featureState{composed: true, timeout: time.Second, ssoProviderDeletionAudit: selected}}
	handle, err := (FeatureSet{state: state}).SSOProviderDeletionAudit()
	if err != nil || handle == nil {
		t.Fatal("selected graph failed to expose its typed audit port", err)
	}
	var port deletionAuditPort = handle
	assertDenied := func(ctx context.Context, request SSOProviderDeletionAuditRequest, want error) {
		t.Helper()
		ack, ackErr := port.Acknowledge(ctx, request)
		applied, applyErr := port.Apply(ctx, request)
		matches := func(err error) bool {
			if _, unavailable := want.(identity.UnavailableError); unavailable {
				return errors.As(err, new(identity.UnavailableError))
			}
			return errors.Is(err, want)
		}
		if !matches(ackErr) || !matches(applyErr) || !reflect.DeepEqual(ack, ssopg.ProviderDeletionAuditAcknowledgementResult{}) ||
			!reflect.DeepEqual(applied, ssopg.ProviderDeletionAuditConsumerApplicationResult{}) || state.active != 0 {
			t.Fatal("unavailable audit operation disclosed proof or retained graph admission", ackErr, applyErr)
		}
	}
	request := SSOProviderDeletionAuditRequest{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	assertDenied(t.Context(), request, identity.UnavailableError{}) // Before Initialize.
	state.features.ready = true
	foreign := request
	foreign.Authentication.TenantID = "other-known"
	assertDenied(t.Context(), foreign, sso.ErrForbidden)
	foreign.Authentication.TenantID = "not-configured"
	assertDenied(t.Context(), foreign, identity.UnavailableError{})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	assertDenied(canceled, request, context.Canceled)
	state.closed = true
	assertDenied(t.Context(), request, identity.UnavailableError{})
	if repeated, err := (FeatureSet{state: state}).SSOProviderDeletionAudit(); repeated != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph exported another audit port", err)
	}
}

func TestSSOProviderDeletionAuditRedactsConfigurationAndRequest(t *testing.T) {
	configuration, _ := deletionAuditSelection(t)
	for _, value := range []any{configuration, SSOProviderDeletionAuditRequest{Authentication: organization.Authentication{TenantID: "private-tenant"}, ProviderID: "private-provider"}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("audit input or signing custody acquired JSON representation", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("audit input or signing custody acquired text representation", err)
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "(redacted)") || strings.Contains(text, "private-tenant") || strings.Contains(text, "private-provider") {
			t.Fatal("audit input or signing custody acquired a diagnostic representation")
		}
	}
}
