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

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func deletionSessionSelection(t *testing.T) (*ssopg.ProviderDeletionSessionAcknowledgementConfig, *ssoProviderDeletionState, *ssopg.ProviderLoginService) {
	t.Helper()
	_, scope := providerDeletionSelectionConfiguration()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71})
	if err != nil {
		t.Fatal(err)
	}
	return &ssopg.ProviderDeletionSessionAcknowledgementConfig{CurrentKeyVersion: 7,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}},
		&ssoProviderDeletionState{scope: snapshotSSOProviderDeletionConfiguration(scope)}, &ssopg.ProviderLoginService{}
}

func TestSSOProviderDeletionSessionSelectionRetainsOriginalOwners(t *testing.T) {
	if selected, err := composeSSOProviderDeletionSession(nil, nil, nil); selected != nil || err != nil {
		t.Fatal("omitted session continuation acquired authority", err)
	}
	signing, owner, login := deletionSessionSelection(t)
	selected, err := composeSSOProviderDeletionSession(signing, owner, login)
	if err != nil || selected == nil || selected.owner != owner || selected.login != login {
		t.Fatal("session continuation replaced original deletion or login ownership", err)
	}
	originalKey := signing.Keys[7]
	delete(signing.Keys, 7)
	if selected.signing.Keys[7] != originalKey {
		t.Fatal("caller changed retained session signing custody")
	}
	for _, missing := range []string{"deletion-owner", "login-owner", "authorization", "typed-nil-authorization", "current-version", "current-key", "retained-key", "retained-version", "too-many-keys"} {
		t.Run(missing, func(t *testing.T) {
			signing, owner, login := deletionSessionSelection(t)
			switch missing {
			case "deletion-owner":
				owner = nil
			case "login-owner":
				login = nil
			case "authorization":
				owner.scope.Deletion.Authorization = nil
			case "typed-nil-authorization":
				owner.scope.Deletion.Authorization = (*selectionOnlyProviderDeleteAuthorization)(nil)
			case "current-version":
				signing.CurrentKeyVersion = 0
			case "current-key":
				delete(signing.Keys, 7)
			case "retained-key":
				signing.Keys[6] = identity.LifecycleAcknowledgementEvidenceKey{}
			case "retained-version":
				signing.Keys[0] = signing.Keys[7]
			case "too-many-keys":
				for version := uint32(1); version <= 65; version++ {
					key, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{0x71})
					if err != nil {
						t.Fatal(err)
					}
					signing.Keys[version] = key
				}
			}
			if selected, err := composeSSOProviderDeletionSession(signing, owner, login); selected != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("incomplete session continuation selection acquired authority", err)
			}
		})
	}
}

func TestSSOProviderDeletionSessionHandleEnforcesGraphLifetimeAndTenant(t *testing.T) {
	signing, owner, login := deletionSessionSelection(t)
	selected, err := composeSSOProviderDeletionSession(signing, owner, login)
	if err != nil {
		t.Fatal(err)
	}
	state := &storeState{lifetime: context.Background(), tenants: map[string]*tenantRecovery{"tenant-a": {}, "other-known": {}},
		features: &featureState{composed: true, timeout: time.Second, ssoProviderDeletion: owner}}
	handle, err := newSSOProviderDeletionSessionService(state, selected)
	if err != nil || handle == nil {
		t.Fatal("selected original graph did not expose a session continuation", err)
	}
	scope := SSOProviderDeletionSessionScope{Authentication: organization.Authentication{TenantID: "tenant-a"}, Network: netip.MustParseAddr("127.0.0.1")}
	assertDenied := func(ctx context.Context, request SSOProviderDeletionSessionScope, unavailable bool, want error) {
		t.Helper()
		for name, operation := range map[string]func() (any, error){
			"manifest": func() (any, error) { return handle.Manifest(ctx, request) },
			"candidates": func() (any, error) {
				return handle.Candidates(ctx, request, ssopg.ProviderDeletionSessionCandidateQuery{})
			},
			"non-issuance": func() (any, error) {
				return handle.ObserveNonIssuance(ctx, request, ssopg.ProviderDeletionSessionSP, "")
			},
			"withdraw":         func() (any, error) { return handle.Withdraw(ctx, request, "") },
			"retry-withdrawal": func() (any, error) { return handle.RetryWithdrawal(ctx, request, "", "") },
			"settle":           func() (any, error) { return handle.Settle(ctx, request, SSOProviderDeletionSessionSettlementQuery{}) },
			"acknowledge":      func() (any, error) { return handle.Acknowledge(ctx, request, "") },
			"apply":            func() (any, error) { return handle.Apply(ctx, request, "") },
		} {
			out, err := operation()
			matches := errors.Is(err, want)
			if unavailable {
				matches = errors.As(err, new(identity.UnavailableError))
			}
			if !matches || !reflect.ValueOf(out).IsZero() || state.active != 0 {
				t.Fatalf("%s disclosed provisional progress or retained graph admission: %v", name, err)
			}
		}
	}
	assertDenied(t.Context(), scope, true, nil)
	state.features.ready = true
	assertDenied(t.Context(), scope, false, sso.ErrInvalidInput) // No native pool or authenticated bearer was configured.
	foreign := scope
	foreign.Authentication.TenantID = "other-known"
	assertDenied(t.Context(), foreign, false, sso.ErrForbidden)
	foreign.Authentication.TenantID = "not-configured"
	assertDenied(t.Context(), foreign, true, nil)
	foreign = scope
	foreign.Network = netip.Addr{}
	assertDenied(t.Context(), foreign, false, sso.ErrForbidden)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	assertDenied(canceled, scope, false, context.Canceled)
	state.closed = true
	assertDenied(t.Context(), scope, true, nil)
	if handle, err := newSSOProviderDeletionSessionService(state, selected); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("closed graph exposed a new continuation", err)
	}
}

func TestSSOProviderDeletionSessionCannotAttachAnotherDeletionOwner(t *testing.T) {
	signing, owner, login := deletionSessionSelection(t)
	selected, err := composeSSOProviderDeletionSession(signing, owner, login)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []*storeState{nil, {}, {features: &featureState{}}, {features: &featureState{composed: true}}} {
		if handle, err := newSSOProviderDeletionSessionService(state, selected); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("absent or unselected graph exposed a continuation", err)
		}
	}
	_, other, _ := deletionSessionSelection(t)
	state := &storeState{features: &featureState{composed: true, ssoProviderDeletion: other}}
	if handle, err := newSSOProviderDeletionSessionService(state, selected); handle != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("session continuation attached to a different deletion graph", err)
	}
}

func TestSSOProviderDeletionSessionSettlementKeepsOriginalLoginAndRetrySelectors(t *testing.T) {
	signing, owner, login := deletionSessionSelection(t)
	selected, err := composeSSOProviderDeletionSession(signing, owner, login)
	if err != nil {
		t.Fatal(err)
	}
	query := SSOProviderDeletionSessionSettlementQuery{Source: ssopg.ProviderDeletionSessionSP, Limit: 64,
		ExpectedRevision: 12, FailedRevocation: "original-failed-revocation"}
	native := selected.settlementQuery(query)
	if native.Login != login || native.Source != query.Source || native.Limit != query.Limit ||
		native.ExpectedRevision != query.ExpectedRevision || native.FailedRevocation != query.FailedRevocation || native.FailedCheckpoint != "" {
		t.Fatal("SP continuation changed the original login, bounded prefix or exact revocation retry")
	}
	query.Source = ssopg.ProviderDeletionSessionIDP
	query.FailedRevocation = ""
	query.FailedCheckpoint = "original-failed-checkpoint"
	native = selected.settlementQuery(query)
	if native.Login != nil || native.Source != query.Source || native.Limit != query.Limit ||
		native.ExpectedRevision != query.ExpectedRevision || native.FailedRevocation != "" || native.FailedCheckpoint != query.FailedCheckpoint {
		t.Fatal("IdP continuation changed source ownership or exact checkpoint retry")
	}
}

func TestSSOProviderDeletionSessionUnavailableHandleReturnsNoProof(t *testing.T) {
	var handle *SSOProviderDeletionSessionService
	if out, err := handle.Manifest(t.Context(), SSOProviderDeletionSessionScope{}); !errors.As(err, new(identity.UnavailableError)) || out.Version != 0 {
		t.Fatal("absent handle fabricated source applicability", err)
	}
	if out, err := handle.Acknowledge(t.Context(), SSOProviderDeletionSessionScope{}, ""); !errors.As(err, new(identity.UnavailableError)) || !reflect.ValueOf(out).IsZero() {
		t.Fatal("absent handle fabricated a signed receipt", err)
	}
}

func TestSSOProviderDeletionSessionRedactsScopeAndHandle(t *testing.T) {
	for _, value := range []any{SSOProviderDeletionSessionScope{Authentication: organization.Authentication{TenantID: "private-tenant"}, ProviderID: "private-provider"}, &SSOProviderDeletionSessionService{}} {
		if _, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("session continuation disclosed private custody through JSON", err)
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
			t.Fatal("session continuation disclosed private custody through text", err)
		}
		if text := fmt.Sprintf("%#v", value); !strings.Contains(text, "(redacted)") || strings.Contains(text, "private-") {
			t.Fatal("session continuation formatting disclosed private scope")
		}
	}
}
