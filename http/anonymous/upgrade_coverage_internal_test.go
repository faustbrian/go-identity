package anonymoushttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/anonymous"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type unusedUpgrader struct{ anonymous.Upgrader }
type unusedProofs struct{ auth.ReauthenticationSource }
type unusedSubjects struct{ anonymous.Store }
type unusedBackend struct{ ratelimit.StrictBackend }

func (unusedBackend) Name() string { return "unused" }
func (unusedBackend) AdmitAtomicStrict(context.Context, ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	panic("the custody refusal must not reach admission")
}

type fixedClock func() time.Time

func (f fixedClock) Now() time.Time { return f() }

type unusedObserver struct{}

func (unusedObserver) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return session.SessionObservation{}, nil
}

// TestUpgradeWithoutResponseCustodyDeniesWithoutCredentials drives the inner
// pipeline without the browser attempt the outer handler installs: Decode
// refuses and Reject writes a credential-free 503.
func TestUpgradeWithoutResponseCustodyDeniesWithoutCredentials(t *testing.T) {
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: unusedBackend{}, Namespace: "upgrade-custody", Key: [32]byte{1}, Now: clock, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(unusedObserver{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "guest-service", Clock: fixedClock(clock), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	guest, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_guest", SameSite: http.SameSiteLaxMode})
	target, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	deviceCookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	deviceKey, _ := session.NewBrowserDeviceKey(1, []byte(strings.Repeat("x", 32)))
	c := UpgradeConfig{
		Network:         identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		Service:         unusedUpgrader{},
		Sessions:        sessions,
		Proofs:          unusedProofs{},
		Subjects:        unusedSubjects{},
		Rate:            rate,
		GuestCookie:     guest,
		TargetCookie:    target,
		Origin:          "https://tenant.example",
		Device:          session.BrowserDeviceConfig{Namespace: "upgrade-custody", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: time.Hour, Cookie: deviceCookie},
		PolicyRevision:  1,
		Audience:        "guest-service",
		Now:             clock,
		MaximumDuration: time.Second,
	}
	h, err := newUpgradeHandler(c, false)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.(*browserPipeline).pipeline.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/anonymous/upgrade", nil))
	var out UpgradeResponse
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out != (UpgradeResponse{CommitOutcome: "none", Error: "unavailable"}) || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("an upgrade without response custody was not denied exactly", w.Code, w.Body.String())
	}
}
