package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
)

type revokeInputProbe struct {
	input   impersonationpg.RevokeInput
	prepare int
	execute int
	admit   int
}

type directRevokeOwner struct{ *revokeInputProbe }

func (directRevokeOwner) AllowsDirectActivation() bool { return true }

func FuzzRevokeClosedBody(f *testing.F) {
	for _, body := range []string{
		denyBody, `{}`, denyBody + `{}`,
		strings.Replace(denyBody, `"expectedVersion":1`, `"expectedVersion":34`, 1),
		strings.Replace(denyBody, `"expectedVersion":1`, `"expectedVersion":35`, 1),
		strings.Replace(denyBody, `"expectedVersion":1`, `"expectedVersion":1,"expectedVersion":2`, 1),
	} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 4096 {
			return
		}
		p := &revokeInputProbe{}
		start := startConfig(nil)
		feature, err := impersonationhttp.NewConfigurableRevokeFeature(impersonationhttp.RevokeConfig{
			Network: start.Network, TrustedOrigins: start.TrustedOrigins, OriginalCookieName: start.OriginalCookieName,
			Native: p, Rate: p, MaximumDuration: start.MaximumDuration,
		}, 32)
		if err != nil {
			t.Fatal(err)
		}
		h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		r := denyRequest(body)
		r.URL.Path = "/v1/impersonation/revoke"
		r.RequestURI = r.URL.RequestURI()
		w := serveDeny(t, h, r)
		if p.admit != 0 || p.execute != 0 || w.Code < 400 {
			t.Fatal("invalid or unowned revoke could admit, execute, or report success")
		}
		if p.prepare == 0 {
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &fields); err != nil || len(fields) != 3 || p.prepare != 1 {
			t.Fatal("non-object or open JSON reached native revoke")
		}
		version, err := strconv.ParseUint(strings.TrimSpace(string(fields["expectedVersion"])), 10, 64)
		if err != nil || version < 1 || version > 34 || version != p.input.ExpectedVersion {
			t.Fatal("unbound grant version reached native revoke")
		}
		var grantID, reason string
		if json.Unmarshal(fields["grantID"], &grantID) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
			grantID != string(p.input.GrantID) || reason != p.input.Reason.StorageText() {
			t.Fatal("grant or reason was absent or changed before native revoke")
		}
	})
}

func (p *revokeInputProbe) Configured() bool { return p != nil }

func (p *revokeInputProbe) AdmitImpersonationRevoke(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error) {
	p.admit++
	return 0, nil
}

func (p *revokeInputProbe) PrepareRevoke(_ context.Context, input impersonationpg.RevokeInput) (impersonationpg.PreparedCommand, error) {
	p.input = input
	p.prepare++
	// Only the real owner can produce an admitted prepared command. Do not
	// manufacture custody to make this transport-input test execute a mutation.
	return impersonationpg.PreparedCommand{}, nil
}

func (p *revokeInputProbe) Execute(context.Context, impersonationpg.PreparedCommand) (identity.CommandResult, error) {
	p.execute++
	return identity.CommandResult{}, nil
}

func TestRevokeHTTPSBindsOriginalCustodyAndExactVersion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured int
		version    uint64
		key        bool
		want       int
		prepared   int
	}{
		{"direct-active", 0, 1, false, http.StatusServiceUnavailable, 1},
		{"direct-terminal-version", 0, 2, false, http.StatusBadRequest, 0},
		{"legacy-active", 1, 3, false, http.StatusServiceUnavailable, 1},
		{"legacy-outside-version", 1, 4, false, http.StatusBadRequest, 0},
		{"configurable-active", 2, 4, false, http.StatusServiceUnavailable, 1},
		{"maximum-active", 32, 34, false, http.StatusServiceUnavailable, 1},
		{"outside-maximum", 32, 35, false, http.StatusBadRequest, 0},
		{"no-caller-key", 2, 4, true, http.StatusBadRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &revokeInputProbe{}
			start := startConfig(nil)
			c := impersonationhttp.RevokeConfig{Network: start.Network, TrustedOrigins: start.TrustedOrigins,
				OriginalCookieName: start.OriginalCookieName, Native: p, Rate: p, MaximumDuration: start.MaximumDuration}
			makeFeature := impersonationhttp.NewRevokeFeature
			if tc.configured == 0 {
				if _, err := impersonationhttp.NewDirectRevokeFeature(c); err == nil {
					t.Fatal("direct Revoke accepted an ordinary approved-grant owner")
				}
				c.Native = directRevokeOwner{p}
				makeFeature = impersonationhttp.NewDirectRevokeFeature
			} else if tc.configured > 1 {
				makeFeature = func(c impersonationhttp.RevokeConfig) (identityhttp.Feature, error) {
					return impersonationhttp.NewConfigurableRevokeFeature(c, tc.configured)
				}
			}
			feature, err := makeFeature(c)
			if err != nil {
				t.Fatal(err)
			}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			body := strings.Replace(denyBody, `"expectedVersion":1`, `"expectedVersion":`+strconv.FormatUint(tc.version, 10), 1)
			r := denyRequest(body)
			r.URL.Path = "/v1/impersonation/revoke"
			r.RequestURI = r.URL.RequestURI()
			if tc.key {
				r.Header.Set("Idempotency-Key", " not-supported ")
			}
			w := serveDeny(t, h, r)
			if w.Code != tc.want || p.prepare != tc.prepared || p.admit != 0 || p.execute != 0 {
				t.Fatalf("selection or pre-admission gate changed: status=%d prepare=%d admit=%d execute=%d", w.Code, p.prepare, p.admit, p.execute)
			}
			if tc.prepared == 1 {
				csrf, err := p.input.Authentication.CSRF.Reveal()
				if err != nil || csrf != startToken(2) || p.input.Authentication.Bearer.Token() != startToken(3) ||
					p.input.Authentication.Tenant != "tenant-a" || p.input.Network != "198.51.100.7" || p.input.Reason.StorageText() != denyReason ||
					string(p.input.GrantID) != startGrantID || p.input.ExpectedVersion != tc.version {
					t.Fatal("revoke did not preserve the original actor or exact intent")
				}
				if _, err := identity.ParseCommandID(string(p.input.CommandID)); err != nil || string(p.input.CommandID) == startGrantID {
					t.Fatal("revoke command must be server-generated and distinct from the grant")
				}
			}
		})
	}
}
