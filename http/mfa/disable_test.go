package mfahttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
)

type disableOwner struct {
	calls  int
	last   mfa.DisableRequest
	result *mfa.DisableResult
}

func (s *disableOwner) Disable(_ context.Context, r mfa.DisableRequest) (mfa.DisableResult, error) {
	s.calls++
	s.last = r
	if s.result != nil {
		return *s.result, nil
	}
	return mfa.DisableResult{CommandID: "AAAAAAAAAAAAAAAAAAAABA", Outcome: identity.CommitOutcomeCommitted, Factors: []mfa.FactorProjection{}}, nil
}
func (*disableOwner) RecoverDisable(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (mfa.DisableResult, error) {
	return mfa.DisableResult{}, identity.UnavailableError{}
}

func TestDisableHTTPRequiresExplicitTargetAndOriginalPurpose(t *testing.T) {
	for _, mode := range []string{"one", "all", "pending", "invalid-state", "removed-target", "duplicate", "all-nonempty", "nil-remaining", "ambiguous-all", "missing-one", "unknown", "wrong-purpose", "missing-csrf", "override-command"} {
		t.Run(mode, func(t *testing.T) {
			base, proofs, _, clock, r := enableFixture(t)
			p := proofs.proof
			p.Proof.Purpose, p.Action = "identity.mfa.disable", "identity.mfa.disable"
			p.Proof.Method, p.Proof.Assurance = "totp", auth.AssuranceMultiFactor
			p.Proof.ID = "AAAAAAAAAAAAAAAAAAAABg"
			p.Proof.IssuedAt, p.Proof.ExpiresAt = clock.now, clock.now.Add(time.Minute)
			if mode == "wrong-purpose" {
				p.Proof.Purpose, p.Action = "identity.mfa.factor-update", "identity.mfa.factor-update"
			}
			proofs.proof = p
			owner := &disableOwner{}
			resultCase := mode == "pending" || mode == "invalid-state" || mode == "removed-target" || mode == "duplicate" || mode == "all-nonempty" || mode == "nil-remaining"
			if resultCase {
				factor := mfa.FactorProjection{ID: "AAAAAAAAAAAAAAAAAAAACQ", Method: "totp", State: mfa.FactorPending, CreatedAt: clock.now.Add(-time.Minute), Version: 1}
				owner.result = &mfa.DisableResult{CommandID: "AAAAAAAAAAAAAAAAAAAABA", Outcome: identity.CommitOutcomeCommitted, Factors: []mfa.FactorProjection{factor}}
				switch mode {
				case "invalid-state":
					owner.result.Factors[0].State = mfa.FactorRevoked
				case "removed-target":
					owner.result.Factors[0].ID = "AAAAAAAAAAAAAAAAAAAABQ"
				case "duplicate":
					owner.result.Factors = append(owner.result.Factors, factor)
				case "nil-remaining":
					owner.result.Factors = nil
				}
			}
			c := DisableConfig{Network: base.Network, Sessions: base.Sessions, Proofs: proofs, Service: owner, Rate: base.Rate, Cookie: base.Cookie, TrustedOrigins: base.TrustedOrigins, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration, MaximumAge: time.Minute}
			body := `{"target":"one","factorID":"AAAAAAAAAAAAAAAAAAAABQ","proofID":"AAAAAAAAAAAAAAAAAAAABg"}`
			switch mode {
			case "all", "all-nonempty":
				body = `{"target":"all","proofID":"AAAAAAAAAAAAAAAAAAAABg"}`
			case "ambiguous-all":
				body = strings.Replace(body, `"one"`, `"all"`, 1)
			case "missing-one":
				body = `{"target":"one","proofID":"AAAAAAAAAAAAAAAAAAAABg"}`
			case "unknown":
				body = strings.Replace(body, `"one"`, `"unknown"`, 1)
			case "override-command":
				body = strings.TrimSuffix(body, "}") + `,"commandID":"AAAAAAAAAAAAAAAAAAAABA"}`
			case "missing-csrf":
				r.Header.Del("X-CSRF-Token")
			}
			r.URL.Path = "/v1/mfa/disable"
			r.RequestURI = r.URL.RequestURI()
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewDisableHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if mode == "pending" {
				if w.Code != 200 || owner.calls != 1 || !strings.Contains(w.Body.String(), `"id":"AAAAAAAAAAAAAAAAAAAACQ"`) || !strings.Contains(w.Body.String(), `"state":1`) || strings.Contains(w.Body.String(), `"LastUsedAt"`) {
					t.Fatal("disable withheld or corrupted safe remaining pending metadata", w.Code)
				}
			} else if resultCase {
				if w.Code != 503 || owner.calls != 1 || !strings.Contains(w.Body.String(), `"commitOutcome":"committed"`) || strings.Contains(w.Body.String(), `"factors"`) {
					t.Fatal("invalid remaining inventory escaped or lost known commitment", w.Code)
				}
			} else if mode == "one" || mode == "all" {
				want := mfa.OneFactor
				if mode == "all" {
					want = mfa.AllFactors
				}
				if w.Code != 200 || owner.calls != 1 || owner.last.Target != want || owner.last.CommandID != "" || owner.last.FactorProof.Purpose != "identity.mfa.disable" || !strings.Contains(w.Body.String(), `"factors":[]`) {
					t.Fatal("disable lost exact native target/purpose custody", w.Code)
				}
			} else if w.Code == 200 || owner.calls != 0 || strings.Contains(w.Body.String(), `"factors"`) {
				t.Fatal("invalid disable reached native mutation", w.Code)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("disable exported cacheable state or successor session")
			}
		})
	}
}

// Security-key disable keeps the two proof methods apart: a security-key
// proof reaches only the key owner and a TOTP proof only the TOTP owner,
// each answering pending factors of its own method only. A keys-only route
// has no TOTP owner or proof source.
func TestDisableHTTPDispatchesSecurityKeyProofsToTheKeyOwner(t *testing.T) {
	for _, mode := range []string{"key-one", "key-all", "key-pending", "totp", "key-remaining-totp", "totp-remaining-key", "key-wrong-purpose", "unknown-proof", "keys-only", "keys-only-totp-proof"} {
		t.Run(mode, func(t *testing.T) {
			base, proofs, _, clock, r := enableFixture(t)
			totp := proofs.proof
			totp.Proof.Purpose, totp.Action = "identity.mfa.disable", "identity.mfa.disable"
			totp.Proof.Method, totp.Proof.Assurance = "totp", auth.AssuranceMultiFactor
			totp.Proof.ID = "AAAAAAAAAAAAAAAAAAAABg"
			totp.Proof.IssuedAt, totp.Proof.ExpiresAt = clock.now, clock.now.Add(time.Minute)
			proofs.proof = totp
			key := totp
			key.Proof.ID, key.Proof.Method = "AAAAAAAAAAAAAAAAAAAABw", "security-key"
			if mode == "key-wrong-purpose" {
				key.Proof.Purpose, key.Action = "identity.mfa.factor-update", "identity.mfa.factor-update"
			}
			keyProofs := &enableOwner{proof: key}
			owner, keys := &disableOwner{}, &disableOwner{}
			pending := func(method string) *mfa.DisableResult {
				return &mfa.DisableResult{CommandID: "AAAAAAAAAAAAAAAAAAAABA", Outcome: identity.CommitOutcomeCommitted, Factors: []mfa.FactorProjection{{ID: "AAAAAAAAAAAAAAAAAAAACQ", Method: method, State: mfa.FactorPending, CreatedAt: clock.now.Add(-time.Minute), Version: 1}}}
			}
			switch mode {
			case "key-pending":
				keys.result = pending("security-key")
			case "key-remaining-totp":
				keys.result = pending("totp")
			case "totp-remaining-key":
				owner.result = pending("security-key")
			}
			c := DisableConfig{Network: base.Network, Sessions: base.Sessions, Proofs: proofs, Service: owner, Rate: base.Rate, Cookie: base.Cookie, TrustedOrigins: base.TrustedOrigins, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration, MaximumAge: time.Minute, SecurityKeys: keys, SecurityKeyProofs: keyProofs}
			if strings.HasPrefix(mode, "keys-only") {
				c.Proofs, c.Service = nil, nil
			}
			proof := string(key.Proof.ID)
			switch mode {
			case "totp", "totp-remaining-key", "keys-only-totp-proof":
				proof = string(totp.Proof.ID)
			case "unknown-proof":
				proof = "AAAAAAAAAAAAAAAAAAAACA"
			}
			body := `{"target":"one","factorID":"AAAAAAAAAAAAAAAAAAAABQ","proofID":"` + proof + `"}`
			if mode == "key-all" {
				body = `{"target":"all","proofID":"` + proof + `"}`
			}
			r.URL.Path = "/v1/mfa/disable"
			r.RequestURI = r.URL.RequestURI()
			r.Body = ioBody(body)
			r.ContentLength = int64(len(body))
			h, err := NewDisableHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			switch mode {
			case "key-one", "key-all", "key-pending", "keys-only":
				want := mfa.OneFactor
				if mode == "key-all" {
					want = mfa.AllFactors
				}
				if w.Code != http.StatusOK || keys.calls != 1 || owner.calls != 0 || keys.last.Target != want || keys.last.FactorProof.Method != "security-key" || keys.last.FactorProof.Purpose != "identity.mfa.disable" {
					t.Fatal("a security-key disable proof did not reach exactly the key owner", w.Code, w.Body.String())
				}
				if mode == "key-pending" && !strings.Contains(w.Body.String(), `"method":"security-key"`) {
					t.Fatal("security-key disable withheld its pending keys", w.Body.String())
				}
			case "totp":
				if w.Code != http.StatusOK || owner.calls != 1 || keys.calls != 0 || owner.last.FactorProof.Method != "totp" {
					t.Fatal("a TOTP disable proof reached the key owner", w.Code)
				}
			case "key-remaining-totp", "totp-remaining-key":
				if w.Code != http.StatusServiceUnavailable || owner.calls+keys.calls != 1 || strings.Contains(w.Body.String(), `"factors"`) {
					t.Fatal("disable answered pending factors of the other method", w.Code, w.Body.String())
				}
			default:
				if w.Code != http.StatusForbidden || owner.calls != 0 || keys.calls != 0 {
					t.Fatal("a refused disable proof reached a native owner", w.Code)
				}
			}
		})
	}
	base, proofs, _, _, _ := enableFixture(t)
	keyProofs := &enableOwner{}
	good := DisableConfig{Network: base.Network, Sessions: base.Sessions, Rate: base.Rate, Cookie: base.Cookie, TrustedOrigins: base.TrustedOrigins, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration, MaximumAge: time.Minute, SecurityKeys: &disableOwner{}, SecurityKeyProofs: keyProofs}
	for name, edit := range map[string]func(*DisableConfig){
		"keys without proofs":  func(c *DisableConfig) { c.SecurityKeyProofs = nil },
		"proofs without keys":  func(c *DisableConfig) { c.SecurityKeys = nil },
		"proofs without owner": func(c *DisableConfig) { c.Proofs = proofs },
		"owner without proofs": func(c *DisableConfig) { c.Service = &disableOwner{} },
	} {
		c := good
		edit(&c)
		if h, err := NewDisableHandler(c); err == nil || h != nil {
			t.Fatal("an incomplete security-key disable route acquired a handler:", name)
		}
	}
	for name, want := range map[string][]string{"totp": {"totp"}, "both": {"totp", "security-key"}, "keys-only": {"security-key"}} {
		c := good
		if name != "keys-only" {
			c.Proofs, c.Service = proofs, &disableOwner{}
		}
		if name == "totp" {
			c.SecurityKeys, c.SecurityKeyProofs = nil, nil
		}
		if h, err := NewDisableHandler(c); err != nil || h == nil {
			t.Fatal("a complete disable route was refused:", name, err)
		}
		var definition struct {
			Description string `json:"description"`
			Responses   map[string]struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]struct {
							Items struct {
								Properties map[string]struct {
									Enum []string `json:"enum"`
								} `json:"properties"`
							} `json:"items"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		}
		if json.Unmarshal(disableWire(c).Definition, &definition) != nil {
			t.Fatal("disable wire is not JSON", name)
		}
		methods := definition.Responses["200"].Content["application/json"].Schema.Properties["factors"].Items.Properties["method"].Enum
		if !slices.Equal(methods, want) || strings.Contains(definition.Description, "security-key") != (name != "totp") || strings.Contains(definition.Description, "TOTP proof") != (name != "keys-only") {
			t.Fatal("disable wire publishes another proof method", name, methods, definition.Description)
		}
		feature, err := NewFeature(FeatureConfig{Disable: &c})
		if err != nil {
			t.Fatal("disable feature refused", name, err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal("disable operations invalid", name, err)
		}
		if _, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Disable", Version: "1"}}, ops, nil); err != nil {
			t.Fatal("disable wire or router invalid", name, err)
		}
	}
}
