package postgres

import (
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// This regression uses the real shared historical scope comparison and native
// command-binding codecs. It supplies no journal, committed result or receipt.
func TestOIDCLocalDispositionOriginalRecoveryPreservesNativeAnonymousFlow(t *testing.T) {
	start, _, _ := enterpriseOIDCStartPlans(t)
	callback := start
	op := ssoOIDCSigninOperation()
	id := [16]byte{99}
	callback.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(id[:]))
	callback.CorrelationID = string(callback.CommandID)
	callback.OperationID, callback.SchemaID, callback.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	for _, tc := range []struct {
		name      string
		binding   identity.CommandBinding
		operation identity.FeatureOperation
	}{
		{"native-start", start, ssoOIDCStartOperation()},
		{"native-callback", callback, op},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.binding.AnonymousFlowID == "" || tc.binding.ValidateFor(tc.operation) != nil {
				t.Fatal("fixture must retain the native original anonymous flow")
			}
			observed := commandObservation{tenant: string(tc.binding.TenantID), purpose: tc.operation.OperationID,
				scope: commandSafeFields(tc.binding, &tc.operation)}
			query := oidcLocalDispositionRecoveryQuery(tc.binding)
			binding, operation, err := commandObservationScope(query, observed, nil)
			if err != nil || binding != tc.binding || operation == nil || *operation != tc.operation {
				t.Fatal("original anonymous flow must survive the exact native scope comparison", err)
			}
			// The narrow repair changes only the omitted original flow. Every
			// other historical scope field must retain the existing mapping.
			withoutFlow := query
			withoutFlow.AnonymousFlowID = ""
			if withoutFlow != creationRecoveryQuery(tc.binding) {
				t.Fatal("repair changed scope beyond the original anonymous flow")
			}
			for _, flow := range []string{"", "foreign-original-flow"} {
				wrong := query
				wrong.AnonymousFlowID = flow
				if _, _, err := commandObservationScope(wrong, observed, nil); err == nil {
					t.Fatal("missing or exchanged original anonymous flow accepted")
				}
			}
		})
	}
}
