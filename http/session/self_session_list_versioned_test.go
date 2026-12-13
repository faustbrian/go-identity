package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

type versionedSelfListOwner struct {
	base   *m38SelfListOwner
	result session.AdmittedVersionedListResult
	calls  int
}

func (p *versionedSelfListOwner) ListVersionedWithAdmission(ctx context.Context, in session.ListRequest, admit func(context.Context, identity.UserID) error) (session.AdmittedVersionedListResult, error) {
	p.calls++
	p.base.input = in
	if err := admit(ctx, "user-a"); err != nil {
		return session.AdmittedVersionedListResult{}, err
	}
	if p.base.returned != nil {
		p.base.returned()
	}
	return p.result, nil
}

func TestM38VersionedSelfListRequiresExplicitCompositionAndRequest(t *testing.T) {
	for _, query := range []string{"limit=1", "limit=1&includeVersion=false", "limit=1&includeVersion=true"} {
		t.Run(query, func(t *testing.T) {
			f, base, c := m38SelfListConfig(t)
			versioned := &versionedSelfListOwner{base: base, result: session.AdmittedVersionedListResult{VersionedListResult: session.VersionedListResult{Sessions: []session.VersionedDevice{{Device: base.result.Sessions[0], Version: 17}}}, AdmissionExpiresAt: base.result.AdmissionExpiresAt}}
			op, err := sessionhttp.NewVersionedSelfSessionListOperation(c, versioned)
			if err != nil {
				t.Fatal(err)
			}
			w := m38SelfListServe(t, f, op.Handler, m38SelfListRequest(f, query))
			if w.Code != http.StatusOK {
				t.Fatal("selected inventory failed", w.Code, w.Body.String())
			}
			selected := strings.HasSuffix(query, "=true")
			if selected {
				if versioned.calls != 1 || base.calls != 0 || !strings.Contains(w.Body.String(), `"version":"17"`) {
					t.Fatal("explicit version selection did not use only typed versioned owner")
				}
			} else {
				if base.calls != 1 || versioned.calls != 0 || strings.Contains(w.Body.String(), `"version"`) {
					t.Fatal("unselected DTO gained a version or selected another owner")
				}
				legacy := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1"))
				if legacy.Code != w.Code || legacy.Body.String() != w.Body.String() {
					t.Fatal("unselected wire bytes changed")
				}
			}
			var body map[string]any
			if json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatal("invalid JSON")
			}
			row := body["sessions"].([]any)[0].(map[string]any)
			wantFields := 6
			if selected {
				wantFields++
			}
			if len(row) != wantFields || len(body) != 1 {
				t.Fatal("versioned projection exposed more than the selected closed page")
			}
		})
	}
	for _, query := range []string{"limit=1&includeVersion=true", "limit=1&includeVersion=false"} {
		f, base, c := m38SelfListConfig(t)
		w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, query))
		if w.Code != http.StatusBadRequest || base.calls != 0 {
			t.Fatal("legacy profile accepted unselected version parameter")
		}
	}
}

func TestM38VersionedSelfListRejectsInvalidSelectionAndLateOrMalformedProjection(t *testing.T) {
	for _, mode := range []string{"bad-selection", "duplicate-selection", "zero-version", "too-many", "expired-admission", "late-return", "nil-owner"} {
		t.Run(mode, func(t *testing.T) {
			f, base, c := m38SelfListConfig(t)
			versioned := &versionedSelfListOwner{base: base, result: session.AdmittedVersionedListResult{VersionedListResult: session.VersionedListResult{Sessions: []session.VersionedDevice{{Device: base.result.Sessions[0], Version: 17}}}, AdmissionExpiresAt: base.result.AdmissionExpiresAt}}
			query := "limit=1&includeVersion=true"
			switch mode {
			case "bad-selection":
				query = "limit=1&includeVersion=TRUE"
			case "duplicate-selection":
				query += "&includeVersion=true"
			case "zero-version":
				versioned.result.Sessions[0].Version = 0
			case "too-many":
				versioned.result.Sessions = append(versioned.result.Sessions, versioned.result.Sessions[0])
			case "expired-admission":
				versioned.result.AdmissionExpiresAt = c.Now()
			case "late-return":
				returned := false
				now := c.Now()
				base.returned = func() { returned = true }
				c.Now = func() time.Time {
					if returned {
						return versioned.result.AdmissionExpiresAt
					}
					return now
				}
			case "nil-owner":
				versioned = nil
			}
			op, err := sessionhttp.NewVersionedSelfSessionListOperation(c, versioned)
			if mode == "nil-owner" {
				if err == nil {
					t.Fatal("typed nil version owner accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			w := m38SelfListServe(t, f, op.Handler, m38SelfListRequest(f, query))
			if w.Code < 400 || strings.Contains(w.Body.String(), "sessions") || base.calls != 0 {
				t.Fatal("invalid versioned request disclosed metadata", w.Code)
			}
		})
	}
}

func TestM38VersionedSelfListWirePreservesExactUint64AndClosedEmptyVariants(t *testing.T) {
	f, base, c := m38SelfListConfig(t)
	versioned := &versionedSelfListOwner{base: base, result: session.AdmittedVersionedListResult{VersionedListResult: session.VersionedListResult{Sessions: []session.VersionedDevice{{Device: base.result.Sessions[0], Version: session.SessionVersion(^uint64(0))}}}, AdmissionExpiresAt: base.result.AdmissionExpiresAt}}
	op, err := sessionhttp.NewVersionedSelfSessionListOperation(c, versioned)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := m38SelfListServe(t, f, h, m38SelfListRequest(f, "limit=1&includeVersion=true"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"version":"18446744073709551615"`) {
		t.Fatal("browser inventory lost exact uint64 precision", w.Code)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/session/list", "get", "responses", "200", "content", "application/json", "schema"} {
		var found bool
		node, found = node.Lookup(key)
		if !found {
			t.Fatal("selected inventory response schema missing")
		}
	}
	for name, tc := range map[string]struct {
		payload []byte
		valid   bool
	}{
		"selected":        {w.Body.Bytes(), true},
		"unselected":      {bytes.Replace(w.Body.Bytes(), []byte(`,"version":"18446744073709551615"`), nil, 1), true},
		"empty":           {[]byte(`{"sessions":[]}`), true},
		"numeric-version": {bytes.Replace(w.Body.Bytes(), []byte(`"18446744073709551615"`), []byte(`17`), 1), false},
		"leading-zero":    {bytes.Replace(w.Body.Bytes(), []byte(`"18446744073709551615"`), []byte(`"017"`), 1), false},
		"zero":            {bytes.Replace(w.Body.Bytes(), []byte(`"18446744073709551615"`), []byte(`"0"`), 1), false},
		"proof":           {bytes.Replace(w.Body.Bytes(), []byte(`"version":`), []byte(`"proof":{},"version":`), 1), false},
	} {
		t.Run(name, func(t *testing.T) {
			instance, err := parse.JSON(t.Context(), bytes.NewReader(tc.payload), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || report.Valid() != tc.valid {
				t.Fatalf("versioned wire validity=%v want=%v err=%v", report.Valid(), tc.valid, err)
			}
		})
	}
}
