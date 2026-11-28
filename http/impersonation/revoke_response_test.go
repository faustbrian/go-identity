package impersonationhttp

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestRevokeResponseRequiresExactCommittedNativeProjection(t *testing.T) {
	operation := identity.FeatureOperation{
		Owner: "identity/impersonation", OperationID: "identity.impersonation.revoke", SchemaID: "impersonation-revoke",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	binding := identity.CommandBinding{
		CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-a", UserID: "target", ActorID: "admin",
		ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		PolicyID: "policy", PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: 1,
		CorrelationID: "AgICAgICAgICAgICAgICAg", RecordID: "AAAAAAAAAAAAAAAAAAAAAQ",
	}
	for _, tc := range []struct {
		name    string
		change  func(*identity.CommandResult)
		err     error
		status  int
		outcome string
	}{
		{"committed", func(*identity.CommandResult) {}, nil, 200, "committed"},
		{"different-policy", func(r *identity.CommandResult) { r.Binding.PolicyVersion++ }, nil, 503, "none"},
		{"different-tenant", func(r *identity.CommandResult) { r.Binding.TenantID = "tenant-b" }, nil, 503, "none"},
		{"different-grant", func(r *identity.CommandResult) { r.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAABA" }, nil, 503, "none"},
		{"different-version", func(r *identity.CommandResult) { r.Feature.BeforeVersion, r.Feature.AfterVersion = 3, 4 }, nil, 503, "none"},
		{"committed-but-withheld", func(*identity.CommandResult) {}, identity.UnavailableError{}, 503, "committed"},
		{"unknown", func(r *identity.CommandResult) {
			r.Outcome, r.AuditEventID = identity.CommitOutcomeUnknown, ""
			r.Feature.BeforeVersion, r.Feature.AfterVersion = 0, 0
		}, identity.UnavailableError{}, 503, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "revocation-audit",
				Feature: &identity.FeatureReceipt{Operation: operation, BeforeVersion: 4, AfterVersion: 5}}
			tc.change(&r)
			w := httptest.NewRecorder()
			writeRevocation(t.Context(), w, binding, r, tc.err, 4)
			var out struct {
				Outcome string             `json:"commitOutcome"`
				Command identity.CommandID `json:"commandID"`
				Grant   *struct {
					ID      string `json:"grantID"`
					Status  string `json:"status"`
					Version uint64 `json:"version"`
				} `json:"grant"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != tc.status || out.Outcome != tc.outcome || len(w.Result().Cookies()) != 0 {
				t.Fatal("incorrect revoke outcome or unexpected cookies", w.Code, out.Outcome, err)
			}
			if tc.outcome == "none" && out.Command != "" || tc.outcome != "none" && out.Command != binding.CommandID {
				t.Fatal("wrong or foreign command correlation")
			}
			if tc.status == 200 {
				if out.Grant == nil || out.Grant.ID != binding.RecordID || out.Grant.Status != "revoked" || out.Grant.Version != 5 {
					t.Fatal("success did not project the exact committed revoked grant")
				}
			} else if out.Grant != nil {
				t.Fatal("unconfirmed or withheld outcome projected grant metadata")
			}
		})
	}
}
