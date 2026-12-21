package apikey_test

import (
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-identity/apikey"
)

func ExampleNewConfigurationRevisionPolicy() {
	current, _ := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "automation", Revision: 2, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "production", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     time.Hour, MaximumRead: time.Second,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled,
	})
	oldSpec := current.Spec()
	oldSpec.Revision, oldSpec.State = 1, apikey.ConfigurationVerifyOnly
	retained, _ := apikey.NewConfiguration(oldSpec)
	until := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	policy, _ := apikey.NewConfigurationRevisionPolicy(current, retained, until)
	issuer, _ := policy.IssuanceConfiguration()
	selected, _ := policy.ResolveVerification("automation", 1, until.Add(-time.Second))
	fmt.Println(issuer.Spec().Revision, selected.Spec().Revision, selected.AllowsIssuance())
	_, err := policy.ResolveVerification("automation", 1, until)
	fmt.Println(errors.Is(err, apikey.ErrDenied))
	// Output:
	// 2 1 false
	// true
}
