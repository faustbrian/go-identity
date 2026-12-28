//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferenceMigrationCatalogSelectionOrder enables Reference user
// anonymization features in pairs and requires that adding either one never
// changes or inserts below a history the other already installed: every
// namespace a selection composes must be an exact prefix of the same
// namespace once one more feature is selected. A violation means a database
// that enabled the features in one order can never enable the other.
func TestReferenceMigrationCatalogSelectionOrder(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationHTTP: true, anonymizeWebAuthn: true, anonymizePasskey: true, anonymizeDeliveryCompletion: true,
		anonymizePasswordCompletion: true, anonymizeRisk: true, anonymizeSessionCompletion: true, anonymizeOTPCompletion: true,
		activeStepUp: true, regeneration: true, anonymizeMFAMaterialCleanup: true, anonymizeMFACompletion: true,
		migrationCatalogSweep: true,
	}, true)
}

type referenceCatalogSelection struct {
	name  string
	apply func(*testing.T, *reference.UserAnonymizationConfiguration)
}

func referenceCatalogSelections() []referenceCatalogSelection {
	var selections []referenceCatalogSelection
	typ := reflect.TypeFor[reference.UserAnonymizationConfiguration]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		if field.Type.Kind() != reflect.Bool || !strings.HasPrefix(field.Name, "Enable") {
			continue
		}
		name := field.Name
		prerequisites := referenceCatalogPrerequisites[name]
		selections = append(selections, referenceCatalogSelection{name: name, apply: func(_ *testing.T, n *reference.UserAnonymizationConfiguration) {
			v := reflect.ValueOf(n).Elem()
			v.FieldByName(name).SetBool(true)
			for field, value := range prerequisites {
				v.FieldByName(field).SetBool(value)
			}
		}})
	}
	return append(selections,
		referenceCatalogSelection{name: "MFACompletion", apply: selectReferenceMFACompletion},
		referenceCatalogSelection{name: "PasswordCompletion", apply: selectReferencePasswordCompletion},
	)
}

// referenceCatalogPrerequisites are the companion settings a selection
// needs to compose: a durable-progress variant needs its sweep, discovery
// needs its erasure or retirement, and a password sweep replaces its staged
// preparation history.
var referenceCatalogPrerequisites = map[string]map[string]bool{
	"EnablePasswordChangeOutputDurableProgress":          {"EnablePasswordChangeOutputSweep": true},
	"EnablePasswordResetCompletionOutputDurableProgress": {"EnablePasswordResetCompletionOutputSweep": true},
	"EnablePasswordChangeAbortedCustodyDiscovery":        {"EnablePasswordChangeAbortedCustodyErasure": true},
	"EnablePasswordChangeUnclaimedInputDiscovery":        {"EnablePasswordChangeUnclaimedInputRetirement": true},
	"EnablePasswordMaterialErasure":                      {"PreparePasswordMaterialErasureHistory": false},
	"EnablePasswordSigninRecordSweep":                    {"PreparePasswordSigninRecordSweepHistory": false},
	"EnablePasswordReauthenticationRecordSweep":          {"PreparePasswordReauthenticationRecordSweepHistory": false},
	"EnablePasswordMFAPrimarySweep":                      {"PreparePasswordMFAPrimarySweepHistory": false},
}

// referenceCatalogSkipped names every selection this graph cannot compose,
// with why. A flag neither composed nor listed fails the sweep, so a new
// selection cannot silently escape it.
var referenceCatalogSkipped = map[string]string{
	"EnablePasswordResetRequestOutputSweep":                    "needs PasswordReset, absent from the settlement graph",
	"EnablePasswordResetRequestOutputDurableProgress":          "needs PasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetCompletionOutputSweep":            "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhoneResetCompletionOutputDurableProgress":          "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetRequestOutputSweep":               "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhoneResetRequestOutputDurableProgress":             "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetRequestInputSweep":                "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetRequestHistoricalInputRetirement": "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetRequestHistoricalInputDiscovery":  "needs PhonePasswordReset, absent from the settlement graph",
	"EnablePhonePasswordResetRequestModernInputRetirement":     "needs PhonePasswordReset, absent from the settlement graph",
	"EnableSessionCacheInvalidation":                           "needs a Valkey session cache, absent from the settlement graph",
	"EnableSessionCacheOwnerApplication":                       "needs a Valkey session cache acknowledgement, absent from the settlement graph",
}

func proveReferenceMigrationCatalogSelectionOrder(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	t.Helper()
	shapes := map[string]map[string]reference.MigrationHistoryShapeForTest{}
	refused := map[string]string{}
	shape := func(selected ...referenceCatalogSelection) (map[string]reference.MigrationHistoryShapeForTest, bool) {
		names := make([]string, 0, len(selected))
		for _, s := range selected {
			names = append(names, s.name)
		}
		slices.Sort(names)
		key := strings.Join(names, "+")
		if got, ok := shapes[key]; ok {
			return got, true
		}
		if _, ok := refused[key]; ok {
			return nil, false
		}
		variant := c
		n := *c.UserAnonymization
		for _, s := range selected {
			s.apply(t, &n)
		}
		variant.UserAnonymization = &n
		stores, err := reference.ComposeStores(variant, deps)
		if err != nil {
			reason := err.Error()
			var invalid identity.InvalidInputError
			if errors.As(err, &invalid) {
				reason = invalid.Field
			}
			refused[key] = reason
			return nil, false
		}
		defer func() { _ = stores.Close(context.WithoutCancel(ctx)) }()
		got, err := reference.MigrationCatalogShapeForTest(ctx, stores)
		if err != nil {
			refused[key] = err.Error()
			return nil, false
		}
		shapes[key] = got
		return got, true
	}
	_ = workers
	base, ok := shape()
	if !ok {
		t.Fatal("the base selection did not compose", refused[""])
	}
	selections := referenceCatalogSelections()
	var violations []string
	prefix := func(small, big map[string]reference.MigrationHistoryShapeForTest, from, to string) {
		// A database that installed the smaller selection must continue in
		// the larger one: its ledger is the smaller canonical history, which
		// must resolve, as Reference resolves ledgers, to a history it begins.
		for namespace, history := range small {
			if !big[namespace].Continues(history.Steps) {
				violations = append(violations, from+" -> "+to+": "+namespace)
			}
		}
	}
	for _, a := range selections {
		single, ok := shape(a)
		if !ok {
			continue
		}
		prefix(base, single, "base", a.name)
		for _, b := range selections {
			if a.name >= b.name {
				continue
			}
			pair, ok := shape(a, b)
			if !ok {
				continue
			}
			prefix(single, pair, a.name, a.name+"+"+b.name)
			if other, ok := shape(b); ok {
				prefix(other, pair, b.name, a.name+"+"+b.name)
			}
		}
	}
	slices.Sort(violations)
	violations = slices.Compact(violations)
	for _, s := range selections {
		_, composed := shapes[s.name]
		_, skipped := referenceCatalogSkipped[s.name]
		if composed == skipped {
			t.Errorf("selection %s composed=%t but skipped=%t; refusal: %s", s.name, composed, skipped, refused[s.name])
		}
	}
	for key, reason := range refused {
		if !strings.Contains(key, "+") && referenceCatalogSkipped[key] == "" {
			continue
		}
		t.Logf("refused selection %s: %s", key, reason)
	}
	// Every covered selection order installs. Signup input after MFA
	// completion uses the shared history's MFA-first variant (W2-MIGGAP A).
	if len(violations) != 0 {
		t.Fatalf("selection orders that cannot both install:\n%s", strings.Join(violations, "\n"))
	}
}
