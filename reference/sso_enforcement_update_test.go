package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type selectionOnlyEnforcementAuthorization struct{}

type selectionOnlyApplicationSigninPolicy struct{}

func (selectionOnlyApplicationSigninPolicy) CheckPasswordSignin(context.Context, passwordpg.PasswordSigninPolicyWork, identity.TenantID, identity.UserID) error {
	panic("selection must not interpret an application callback as native enforcement")
}

func (*selectionOnlyEnforcementAuthorization) ObserveEnforcementUpdateAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	panic("selection must not evaluate enforcement authority")
}

func (*selectionOnlyEnforcementAuthorization) ObserveBreakGlassIssueAuthorization(context.Context, authorization.DecisionContext, uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	panic("selection must not evaluate recovery authority")
}

func enforcementUpdateSelectionConfiguration() StoreConfiguration {
	c := referenceRequiredSSOFixture()
	c.SSOEnforcementUpdate = &SSOEnforcementUpdateConfiguration{
		TenantID: "tenant-a", OrganizationID: "org-a", PolicyID: "sso-enforcement", KeyReference: "envelope",
		Authorization: &selectionOnlyEnforcementAuthorization{}, BreakGlassAuthorization: &selectionOnlyEnforcementAuthorization{},
		ReasonCommitmentKey: [32]byte{1}, MaximumTOTPAge: 5 * time.Minute,
	}
	c.SSOEnforcementUpdate.RecoveryIssuer.Audience = "identity.sso.break-glass"
	return c
}

func TestSSOEnforcementUpdateRequiresSelectedNativeSigninPolicy(t *testing.T) {
	for name, policy := range map[string]passwordpg.PasswordSigninPolicy{
		"absent":               nil,
		"typed nil":            (*ssopg.EnforcementSigninPolicy)(nil),
		"application callback": selectionOnlyApplicationSigninPolicy{},
	} {
		t.Run(name, func(t *testing.T) {
			c := enforcementUpdateSelectionConfiguration()
			c.PasswordSignin.Native.SigninPolicy = policy
			if err := validateSSOEnforcementUpdateSelection(c); err == nil {
				t.Fatal("an update owner without the native sign-in gate was selected")
			}
		})
	}
	c := enforcementUpdateSelectionConfiguration()
	if err := validateSSOEnforcementUpdateSelection(c); err != nil {
		t.Fatal("native-only enforcement selection required an HTTP route", err)
	}
}

func TestSSOEnforcementUpdateRejectsIncompleteSelection(t *testing.T) {
	for name, change := range map[string]func(*StoreConfiguration){
		"native":             func(c *StoreConfiguration) { c.SSOEnforcementUpdate = nil },
		"session":            func(c *StoreConfiguration) { c.Session = nil },
		"request custody":    func(c *StoreConfiguration) { c.OTP = nil },
		"password owner":     func(c *StoreConfiguration) { c.PasswordSignin = nil },
		"authority":          func(c *StoreConfiguration) { c.SSOEnforcementUpdate.Authorization = nil },
		"recovery authority": func(c *StoreConfiguration) { c.SSOEnforcementUpdate.BreakGlassAuthorization = nil },
		"typed nil authority": func(c *StoreConfiguration) {
			c.SSOEnforcementUpdate.Authorization = (*selectionOnlyEnforcementAuthorization)(nil)
		},
		"typed nil recovery authority": func(c *StoreConfiguration) {
			c.SSOEnforcementUpdate.BreakGlassAuthorization = (*selectionOnlyEnforcementAuthorization)(nil)
		},
		"tenant":               func(c *StoreConfiguration) { c.SSOEnforcementUpdate.TenantID = "" },
		"organization ID":      func(c *StoreConfiguration) { c.SSOEnforcementUpdate.OrganizationID = "" },
		"policy ID":            func(c *StoreConfiguration) { c.SSOEnforcementUpdate.PolicyID = "" },
		"envelope key":         func(c *StoreConfiguration) { c.SSOEnforcementUpdate.KeyReference = "" },
		"recovery audience":    func(c *StoreConfiguration) { c.SSOEnforcementUpdate.RecoveryIssuer.Audience = "signup" },
		"reason key":           func(c *StoreConfiguration) { c.SSOEnforcementUpdate.ReasonCommitmentKey = [32]byte{} },
		"factor age":           func(c *StoreConfiguration) { c.SSOEnforcementUpdate.MaximumTOTPAge = 0 },
		"excessive factor age": func(c *StoreConfiguration) { c.SSOEnforcementUpdate.MaximumTOTPAge = 5*time.Minute + time.Nanosecond },
		"rate":                 func(c *StoreConfiguration) { c.HTTPRate = nil },
		"origins":              func(c *StoreConfiguration) { c.HTTPSSOEnforcementUpdate.Origins = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := enforcementUpdateSelectionConfiguration()
			c.HTTPRate = &HTTPRateConfiguration{}
			c.HTTPSSOEnforcementUpdate = &HTTPSSOEnforcementUpdateConfiguration{Origins: []identityhttp.Origin{"https://identity.example.test"}}
			change(&c)
			if err := validateSSOEnforcementUpdateSelection(c); err == nil {
				t.Fatal("incomplete enforcement selection was accepted")
			}
		})
	}
}

func TestSSOEnforcementUpdateRetainsRequiredSigninSelectionGuard(t *testing.T) {
	c := enforcementUpdateSelectionConfiguration()
	c.PasswordSignup = &PasswordSignupConfiguration{VerificationSignin: &passwordpg.VerificationSigninConfig{}}
	var invalid identity.InvalidInputError
	if err := validateSSOEnforcementUpdateSelection(c); !errors.As(err, &invalid) || invalid.Field != "reference_required_sso_signin" {
		t.Fatal("enforcement update admitted an ungated sign-in owner", err)
	}
}

func TestSSOEnforcementUpdateRejectsForeignScopeBeforeNativeAccess(t *testing.T) {
	s := &ssoEnforcementUpdateState{scope: *enforcementUpdateSelectionConfiguration().SSOEnforcementUpdate}
	for name, browser := range map[string]ssohttp.EnforcementUpdateBrowser{
		"tenant":  {TenantID: "foreign", Network: netip.MustParseAddr("127.0.0.1")},
		"network": {TenantID: "tenant-a"},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := s.UpdateEnforcement(context.Background(), browser, ssohttp.EnforcementUpdateRequest{OrganizationID: "org-a"})
			if !errors.Is(err, sso.ErrForbidden) || result.Completion.Binding.CommandID != "" {
				t.Fatal("foreign browser reached the native enforcement owner", err)
			}
		})
	}
	_, err := s.UpdateEnforcement(context.Background(), ssohttp.EnforcementUpdateBrowser{TenantID: "tenant-a", Network: netip.MustParseAddr("127.0.0.1")}, ssohttp.EnforcementUpdateRequest{OrganizationID: "foreign"})
	if !errors.Is(err, sso.ErrForbidden) {
		t.Fatal("request-selected organization replaced the trusted scope", err)
	}
}

// The enforcement router's provider window defaults to the v1 domain bound,
// accepts any explicit window up to 128 and refuses a larger one at selection.
func TestSSOEnforcementUpdateProviderWindow(t *testing.T) {
	c := enforcementUpdateSelectionConfiguration()
	if got := c.SSOEnforcementUpdate.maximumProviders(); DefaultSSOEnforcementMaximumProviders != 128 || got != DefaultSSOEnforcementMaximumProviders {
		t.Fatal("the default provider window is not the v1 domain bound", got)
	}
	for _, window := range []uint32{1, 2, 128} {
		c := enforcementUpdateSelectionConfiguration()
		c.SSOEnforcementUpdate.MaximumProviders = window
		if err := validateSSOEnforcementUpdateSelection(c); err != nil || c.SSOEnforcementUpdate.maximumProviders() != window {
			t.Fatal("an explicit provider window was refused or ignored", window, err)
		}
	}
	c.SSOEnforcementUpdate.MaximumProviders = 129
	if err := validateSSOEnforcementUpdateSelection(c); err == nil {
		t.Fatal("a provider window above 128 was selected")
	}
}

// The minimum transport limits admit the largest v1 request: the worst-case
// body fits the byte bound, and smaller limits are refused at composition.
func TestSSOEnforcementUpdateMinimumTransportLimits(t *testing.T) {
	domains := make([]string, 128)
	for i := range domains {
		label := fmt.Sprintf("%03d", i) + strings.Repeat("a", 60)
		domains[i] = label + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".com"
		if len(domains[i]) != 253 {
			t.Fatal("fixture domain is not 253 bytes", len(domains[i]))
		}
	}
	exclusions := make([]map[string]any, 32)
	for i := range exclusions {
		exclusions[i] = map[string]any{"userID": strings.Repeat("u", 128), "policyVersion": uint64(math.MaxUint64 - 1), "factorID": strings.Repeat("f", 22),
			"enrollmentVersion": uint64(math.MaxUint64 - 1), "factorAuthorityVersion": uint64(math.MaxUint64 - 1)}
	}
	body, err := json.Marshal(map[string]any{"organizationID": strings.Repeat("o", 128), "expectedVersion": uint64(math.MaxUint64 - 2), "mode": "disabled",
		"verifiedDomains": domains, "recoveryExclusions": exclusions})
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > enforcementUpdateMinimumBytes {
		t.Fatal("the largest v1 request exceeds the minimum byte bound", len(body))
	}
	fit := identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 2048, MaximumBodyBytes: enforcementUpdateMinimumBytes,
		MaximumDecodedBytes: enforcementUpdateMinimumBytes, MaximumFields: enforcementUpdateMinimumFields, MaximumDepth: enforcementUpdateMinimumDepth}
	if !enforcementUpdateLimitsFit(fit) {
		t.Fatal("the minimum limits were refused")
	}
	for name, change := range map[string]func(*identityhttp.Limits){
		"fields":  func(l *identityhttp.Limits) { l.MaximumFields-- },
		"depth":   func(l *identityhttp.Limits) { l.MaximumDepth-- },
		"body":    func(l *identityhttp.Limits) { l.MaximumBodyBytes-- },
		"decoded": func(l *identityhttp.Limits) { l.MaximumDecodedBytes-- },
	} {
		small := fit
		change(&small)
		if enforcementUpdateLimitsFit(small) {
			t.Fatalf("undersized %s limits were accepted", name)
		}
	}
}
