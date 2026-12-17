package mfahttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestAdminRecoveryIssueFeatureIsOptInAndExecutesNativeLeaf(t *testing.T) {
	c, owner, quota, request, _ := adminRecoveryIssueFixture(t)
	feature, err := NewFeature(FeatureConfig{AdminMFARecoveryIssue: &c})
	if err != nil {
		t.Fatal("issuance selection requires unrelated MFA operations", err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(ops) != 1 {
		t.Fatal("issuance selection did not remain one operation", err)
	}
	op := ops[0]
	if op.Record.OperationID != "identity.admin.mfa-recovery-issue" || op.Route.Method != http.MethodPost || op.Route.Path != request.URL.Path || op.Record.Idempotency != "rotate" || op.Record.RatePolicy != "rate.admin" || op.Route.CSRF.Mode != identityhttp.CSRFSessionState || op.Route.CSRF.TokenHeader != "X-CSRF-Token" || op.Route.CSRF.RefererFallback != identityhttp.RefererFallbackDeny {
		t.Fatal("mount changed canonical issuance policy")
	}
	router, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Selected recovery issuance", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("selected issuance cannot compose its own wire", err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != http.StatusOK || owner.calls != 1 || quota.calls != 1 || !bytes.Contains(w.Body.Bytes(), []byte(`"queued":true`)) {
		t.Fatal("mounted route did not execute the native issuance boundary", w.Code, w.Body.String())
	}
	var published map[string]any
	if json.Unmarshal(document.JSON(), &published) != nil {
		t.Fatal("invalid composed OpenAPI")
	}
	paths := published["paths"].(map[string]any)
	if len(paths) != 1 || paths["/v1/admin/mfa-recovery-issue"] == nil || paths["/v1/admin/mfa-reset"] != nil || paths["/v1/mfa/recovery-use"] != nil {
		t.Fatal("issuance selection exposed unrelated recovery operations")
	}
	properties := paths["/v1/admin/mfa-recovery-issue"].(map[string]any)["post"].(map[string]any)
	if properties["operationId"] != "identity.admin.mfa-recovery-issue" {
		t.Fatal("composed document lost native operation identity")
	}
}

func TestAdminRecoveryIssueFeatureOmissionExposesNoRouteOrDocument(t *testing.T) {
	c, owner, _, request, _ := adminRecoveryIssueFixture(t)
	other, _, _, _, _ := enableFixture(t)
	feature, err := NewFeature(FeatureConfig{Enable: &other})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Enrollment only", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != http.StatusNotFound || owner.calls != 0 || bytes.Contains(document.JSON(), []byte("/v1/admin/mfa-recovery-issue")) {
		t.Fatal("unselected administrative issuance acquired a public surface", w.Code)
	}
	if feature, err := NewFeature(FeatureConfig{AdminMFARecoveryIssue: &AdminMFARecoveryIssueConfig{}}); err == nil || len(feature.Operations()) != 0 {
		t.Fatal("invalid selected issuance produced a partial feature")
	}
}

func TestAdminRecoveryIssueFeaturePreservesExistingDefaultAndPasswordAliases(t *testing.T) {
	for _, alias := range []string{"default", "password"} {
		t.Run(alias, func(t *testing.T) {
			legacy, _, _, _ := handlerFixture(t)
			selection := FeatureConfig{TOTPVerify: &legacy}
			if alias == "password" {
				selection = FeatureConfig{PasswordTOTPVerify: &legacy}
			}
			before, err := NewFeature(selection)
			if err != nil {
				t.Fatal(err)
			}
			c, _, _, _, _ := adminRecoveryIssueFixture(t)
			selection.AdminMFARecoveryIssue = &c
			after, err := NewFeature(selection)
			if err != nil || len(after.Operations()) != 2 {
				t.Fatal("issuance could not coexist with original MFA selection", err)
			}
			original := before.Operations()[0]
			var existing *identityhttp.OperationDescriptor
			for _, op := range after.Operations() {
				if op.Record.OperationID == original.Record.OperationID {
					existing = &op
				}
			}
			if existing == nil || existing.Route != original.Route || !bytes.Equal(existing.Wire.Definition, original.Wire.Definition) {
				t.Fatal("administrative mount changed original variant/default contract")
			}
		})
	}
}

func TestAdminRecoveryIssueFeatureMiddlewareBindsActualPipeline(t *testing.T) {
	c, owner, _, request, _ := adminRecoveryIssueFixture(t)
	hooks := 0
	middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/mfa", Middleware: identityhttp.Middleware{Name: "admin-issue-hook", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hooks++
			next.ServeHTTP(w, r)
		})
	}}}}
	feature, err := NewFeatureWithMiddleware(FeatureConfig{AdminMFARecoveryIssue: &c}, middleware)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	feature.Operations()[0].Handler.ServeHTTP(w, request)
	if w.Code != http.StatusOK || owner.calls != 1 || hooks != 1 {
		t.Fatal("registration lost real pipeline hooks", w.Code, hooks)
	}
}

func TestAdminRecoveryIssueFeatureWireClosesNativeRequestAndOutput(t *testing.T) {
	c, _, _, request, _ := adminRecoveryIssueFixture(t)
	feature, err := NewFeature(FeatureConfig{AdminMFARecoveryIssue: &c})
	if err != nil {
		t.Fatal(err)
	}
	op := feature.Operations()[0]
	var wire, output map[string]any
	if json.Unmarshal(op.Wire.Definition, &wire) != nil {
		t.Fatal("invalid operation wire")
	}
	body := wire["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	props := body["properties"].(map[string]any)
	required := body["required"].([]any)
	want := []string{"commandID", "approvalReference", "targetSubjectID", "approverID", "reason", "resetCommandID", "resetFactorAuthorityVersion", "resetCascadeID", "resetCascadeGeneration", "identifierKind", "identifierID", "identifierVersion", "verificationVersion"}
	if body["additionalProperties"] != false || len(props) != len(want) || len(required) != len(want) {
		t.Fatal("wire did not retain the closed explicit native request")
	}
	for _, name := range want {
		if props[name] == nil || !slices.Contains(required, any(name)) {
			t.Fatal("wire omitted required native input", name)
		}
	}
	for _, parameter := range wire["parameters"].([]any) {
		name := parameter.(map[string]any)["name"]
		if name == "Idempotency-Key" || name == "Authorization" {
			t.Fatal("wire advertised forbidden authority or retry header")
		}
	}
	w := httptest.NewRecorder()
	op.Handler.ServeHTTP(w, request)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &output) != nil {
		t.Fatal("mounted response unavailable", w.Code)
	}
	success := wire["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	for name := range output {
		if success["properties"].(map[string]any)[name] == nil {
			t.Fatal("mounted response emits an undocumented field", name)
		}
	}
	if output["requestCommandID"] == output["commandID"] || len(output) != 4 {
		t.Fatal("wire conflated correlation with native command or disclosed extra material")
	}
}
