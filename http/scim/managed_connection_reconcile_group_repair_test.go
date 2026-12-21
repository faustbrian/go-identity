package scimhttp_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
)

func newReconcileGroupRepairFixture(t *testing.T) *reconcileTransportFixture {
	t.Helper()
	f := newReconcileApplyFixture(t)
	f.config.MembershipWithdrawal, f.config.GroupSourceRepair = false, true
	f.result.Counts = scim.ConnectionReconcileCounts{Update: 1}
	return f
}

// This proves transport projection/custody, not native commit. The real
// registered child and original recovery are separately exercised in PostgreSQL.
func TestManagedConnectionReconcileGroupRepairProjectsOnlyOriginalNativeUpdate(t *testing.T) {
	f := newReconcileGroupRepairFixture(t)
	handler := f.handler(t, nil)
	var first string
	for i := range 2 {
		w := managedServe(handler, f.request(reconcileApplyBody))
		if w.Code != http.StatusOK {
			t.Fatalf("selected source repair status=%d body=%s", w.Code, w.Body.String())
		}
		var body struct {
			Result struct {
				Mode     string
				Examined uint32
				Counts   scim.ConnectionReconcileCounts
			}
		}
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Result.Mode != "apply" || body.Result.Examined != 1 || body.Result.Counts != (scim.ConnectionReconcileCounts{Update: 1}) {
			t.Fatal("transport changed exact native source-repair evidence")
		}
		if i == 0 {
			first = w.Body.String()
		} else if w.Body.String() != first {
			t.Fatal("same-key native observation changed on replay")
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "Cursor") || strings.Contains(w.Body.String(), reconcileCookie) || strings.Contains(w.Body.String(), reconcileCSRF) {
			t.Fatal("repair exposed credentials, a cursor or cacheable response")
		}
	}
	key, err := identity.NewIdempotencyKey([]byte("original-reconcile-key"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := key.Digest([32]byte{9})
	if f.rateCalls != 2 || len(f.requests) != 2 {
		t.Fatal("repair bypassed shared admission or duplicated native invocation")
	}
	for i, selector := range f.requests {
		got, err := f.keys[i].Digest([32]byte{9})
		if err != nil || got != want || selector.Mode != scim.ConnectionReconcileApply || selector.Limit != 1 || selector.Cursor != "" || selector.ConnectionID != managedConnection || selector.ExpectedVersion != 7 {
			t.Fatal("repair replaced original selector/key custody")
		}
	}
}

func TestManagedConnectionReconcileGroupRepairDoesNotBroadenOtherProfiles(t *testing.T) {
	for _, kind := range []string{"disabled", "withdrawal", "remove-result", "create-result", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			f := newReconcileGroupRepairFixture(t)
			want := http.StatusServiceUnavailable
			switch kind {
			case "disabled":
				f.config.GroupSourceRepair = false
				want = http.StatusBadRequest
			case "withdrawal":
				f.config.GroupSourceRepair, f.config.MembershipWithdrawal = false, true
			case "remove-result":
				f.result.Counts = scim.ConnectionReconcileCounts{Remove: 1}
			case "create-result":
				f.result.Counts = scim.ConnectionReconcileCounts{Create: 1}
			case "unknown":
				f.nativeError = identity.UnknownCommitError{}
			}
			w := managedServe(f.handler(t, nil), f.request(reconcileApplyBody))
			if w.Code != want || strings.Contains(w.Body.String(), "result") {
				t.Fatal("another profile or unconfirmed count acquired successful repair", w.Code, want)
			}
			if kind == "disabled" && (f.rateCalls != 0 || len(f.requests) != 0) {
				t.Fatal("disabled repair reached native admission")
			}
		})
	}
	f := newReconcileGroupRepairFixture(t)
	f.config.MembershipWithdrawal = true
	if _, err := scimhttp.NewManagedConnectionReconcileFeature(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("competing Apply profiles acquired an HTTP owner", err)
	}
}

func TestManagedConnectionReconcileGroupRepairRetainsClosedSelector(t *testing.T) {
	for _, body := range []string{
		strings.Replace(reconcileApplyBody, "apply", "dry-run", 1),
		strings.Replace(reconcileApplyBody, `"limit":1`, `"limit":2`, 1),
		strings.TrimSuffix(reconcileApplyBody, "}") + `,"cursor":"other-page"}`,
	} {
		f := newReconcileGroupRepairFixture(t)
		w := managedServe(f.handler(t, nil), f.request(body))
		if w.Code != http.StatusBadRequest || f.rateCalls != 0 || len(f.requests) != 0 {
			t.Fatal("unsupported repair selector reached admission", w.Code)
		}
	}
}

func TestManagedConnectionReconcileGroupRepairWireMatchesExactUpdate(t *testing.T) {
	f := newReconcileGroupRepairFixture(t)
	feature, err := scimhttp.NewManagedConnectionReconcileFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document := protocolRouter(t, f.config.Network, operations)
	var wire struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct{ Schema json.RawMessage }
			}
			Responses map[string]struct {
				Content map[string]struct{ Schema json.RawMessage }
			}
		}
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	op := wire.Paths[reconcilePath]["post"]
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	validate := func(definition json.RawMessage, body string, want bool) {
		t.Helper()
		schema, err := compiler.Compile(t.Context(), definition)
		if err != nil {
			t.Fatal(err)
		}
		result, err := schema.Validate(t.Context(), []byte(body))
		if err != nil || result.Valid != want {
			t.Fatal("source repair wire mismatch", result.Valid, want, err)
		}
	}
	request := op.RequestBody.Content["application/json"].Schema
	validate(request, reconcileApplyBody, true)
	validate(request, strings.Replace(reconcileApplyBody, "apply", "dry-run", 1), false)
	validate(request, strings.Replace(reconcileApplyBody, `"limit":1`, `"limit":2`, 1), false)
	w := managedServe(handler, f.request(reconcileApplyBody))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	response := op.Responses["200"].Content["application/json"].Schema
	validate(response, w.Body.String(), true)
	validate(response, strings.Replace(strings.Replace(w.Body.String(), `"update":1`, `"update":0`, 1), `"remove":0`, `"remove":1`, 1), false)
	validate(response, strings.TrimSuffix(w.Body.String(), "}}")+`,"nextCursor":"fake"}}`, false)
}
