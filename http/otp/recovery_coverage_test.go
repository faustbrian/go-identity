package otphttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestRecoveryCoverageConstructorRefusals(t *testing.T) {
	rows := []struct {
		name string
		edit func(*otphttp.SigninRecoveryConfig)
	}{
		{
			"no tenant hosts",
			func(c *otphttp.SigninRecoveryConfig) {
				c.Network.TenantHosts = nil
			},
		},
		{
			"no origin",
			func(c *otphttp.SigninRecoveryConfig) {
				c.Origin = ""
			},
		},
		{
			"foreign flow cookie",
			func(c *otphttp.SigninRecoveryConfig) {
				c.FlowCookie, _ = session.NewCookiePolicy(
					session.CookieConfig{
						Name:     "__Host-other_flow",
						SameSite: http.SameSiteLaxMode,
					},
				)
			},
		},
		{
			"no actor",
			func(c *otphttp.SigninRecoveryConfig) {
				c.ActorID = ""
			},
		},
	}
	for _, row := range rows {
		c, _, _, _ := recoveryFixture(t)
		row.edit(&c)
		if h, err := otphttp.NewSigninRecoveryHandler(c); h != nil || err == nil {
			t.Fatal("incomplete recovery configuration was admitted", row.name)
		}
		if _, err := otphttp.NewSigninRecoveryFeature(c); err == nil {
			t.Fatal("incomplete recovery feature was selected", row.name)
		}
		signin, _, _ := fixture(t)
		if _, err := otphttp.NewSigninFeatureWithRecovery(signin, c); err == nil {
			t.Fatal("incomplete recovery joined the signin feature", row.name)
		}
	}
	c, _, _, _ := recoveryFixture(t)
	if h, err := otphttp.NewSigninRecoveryHandlerWithMiddleware(
		c,
		[]identityhttp.MiddlewareDescriptor{{}},
	); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor built recovery", err)
	}
	for _, value := range []any{c, otphttp.SigninRecoveryState{}} {
		if data, err := json.Marshal(value); data != nil || err == nil {
			t.Fatal("recovery value serialized", fmt.Sprintf("%T", value))
		}
		if data, err := value.(interface {
			MarshalText() ([]byte, error)
		}).MarshalText(); data != nil || !errors.Is(err, otp.ErrSensitiveSerialization) {
			t.Fatal("recovery value text-serialized", fmt.Sprintf("%T", value))
		}
	}
	signin, _, _ := fixture(t)
	signin.Origin = ""
	if _, err := otphttp.NewSigninFeatureWithRecovery(signin, c); err == nil {
		t.Fatal("incomplete signin joined the recovery feature")
	}
}

func TestRecoveryCoverageRefusesMalformedInput(t *testing.T) {
	c, _, body, _ := recoveryFixture(t)
	var fields map[string]any
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	edit := func(change func(map[string]any)) string {
		var copy map[string]any
		_ = json.Unmarshal([]byte(body), &copy)
		change(copy)
		out, _ := json.Marshal(copy)
		return string(out)
	}
	rows := map[string]string{
		"bad flow": edit(
			func(m map[string]any) {
				m["flowID"] = "not a flow"
			},
		),
		"attempt missing field": edit(
			func(m map[string]any) {
				delete(
					m["recovery"].(map[string]any)["attempt"].(map[string]any),
					"fingerprint",
				)
			},
		),
		"attempt is send": edit(
			func(m map[string]any) {
				recovery := m["recovery"].(map[string]any)
				recovery["sendCommandID"] = recovery["attempt"].(map[string]any)["commandID"]
			},
		),
	}
	for name, text := range rows {
		owner := &recoveryOwner{t: t}
		c.Service = owner
		h, err := otphttp.NewSigninRecoveryHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, recoveryRequest(text))
		if out := signinReply(t, w); w.Code != 400 ||
			out.Error != "invalid_request" ||
			out.CommitOutcome != "none" ||
			out.Recovery != nil ||
			owner.calls != 0 {
			t.Fatal("malformed recovery input was admitted", name, w.Code, out)
		}
	}
	owner := &recoveryOwner{t: t}
	c.Service = owner
	h, err := otphttp.NewSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := recoveryRequest(body)
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(cancelOnRead{cancel})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if out := signinReply(t, w); w.Code != http.StatusServiceUnavailable ||
		out.Error != "unavailable" ||
		out.CommitOutcome != "none" ||
		owner.calls != 0 {
		t.Fatal("a canceled recovery body read was not an outage", w.Code, out)
	}
}

func TestRecoveryCoverageReportsPendingAndContinuationsExactly(t *testing.T) {
	c, owner, body, original := recoveryFixture(t)
	result := original
	result.Issuance.CommitOutcome, result.Issuance.RetryAfter = identity.CommitOutcomeInProgress, 1500*
		time.Millisecond
	owner.result = result
	h, err := otphttp.NewSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, recoveryRequest(body))
	if out := signinReply(t, w); w.Code != http.StatusAccepted ||
		out.Error != "in_progress" ||
		out.CommitOutcome != "in_progress" ||
		w.Header().Get("Retry-After") != "2" ||
		out.Recovery == nil ||
		out.CommandID != original.Issuance.CommandID {
		t.Fatal("a recovered running command was not reported exactly", w.Code, out)
	}
	// An email recovery never carries a continuation, and a phone recovery
	// never carries a revealable proof.
	for _, phone := range []bool{false, true} {
		c, _, body, original := recoveryFixture(t)
		var wire string
		mfaResult := phoneMFAResult(
			t,
			time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC),
			original,
			!phone,
			&wire,
		)
		mfaResult.Issuance.Replayed = true
		owner := &phoneMFAOwner{result: mfaResult}
		c.Service = owner
		factory, path := otphttp.NewSigninRecoveryHandler, "/v1/otp/signin/recover"
		if phone {
			factory, path = otphttp.NewPhoneSigninRecoveryHandler, "/v1/phone/signin/recover"
		}
		h, err := factory(c)
		if err != nil {
			t.Fatal(err)
		}
		r := recoveryRequest(body)
		r.URL.Path = path
		r.RequestURI = r.URL.RequestURI()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out := signinReply(t, w)
		if w.Code != http.StatusServiceUnavailable ||
			out.Error != "unavailable" ||
			out.ChallengeRequired ||
			out.ChallengeID != "" ||
			w.Header().Get("X-MFA-Token") != "" ||
			owner.calls != 1 {
			t.Fatal(
				"an unprovable recovered continuation was reported",
				phone,
				w.Code,
				out,
			)
		}
	}
}

func TestSigninLocalizationCoverageRefusesExportAndPartialFeatures(t *testing.T) {
	config := signinLocalization(t)
	if got := fmt.Sprintf("%v", config); got != "otphttp.SigninLocalizationConfig(redacted)" {
		t.Fatal("localization configuration formatted its catalogs", got)
	}
	if data, err := json.Marshal(config); data != nil || err == nil {
		t.Fatal("localization configuration serialized")
	}
	if data, err := config.MarshalText(); data != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("localization configuration text-serialized")
	}
	send, _, _ := sendFixture(t)
	signin, s, _ := fixture(t)
	s.result = nil
	recovery, _, _, _ := recoveryFixture(t)
	if _, err := otphttp.NewEmailSigninFeatureWithLocalization(send, signin, recovery, config); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(
		*otphttp.EmailSigninSendConfig,
		*otphttp.SigninConfig,
		*otphttp.SigninRecoveryConfig,
	){
		"send": func(
			c *otphttp.EmailSigninSendConfig,
			_ *otphttp.SigninConfig,
			_ *otphttp.SigninRecoveryConfig,
		) {
			c.Origin = ""
		},
		"signin": func(
			_ *otphttp.EmailSigninSendConfig,
			c *otphttp.SigninConfig,
			_ *otphttp.SigninRecoveryConfig,
		) {
			c.Origin = ""
		},
		"recovery": func(
			_ *otphttp.EmailSigninSendConfig,
			_ *otphttp.SigninConfig,
			c *otphttp.SigninRecoveryConfig,
		) {
			c.Origin = ""
		},
	} {
		a, b, c := send, signin, recovery
		edit(&a, &b, &c)
		if f, err := otphttp.NewEmailSigninFeatureWithLocalization(a, b, c, config); err == nil || len(f.Operations()) != 0 {
			t.Fatal("a partial localized email signin feature was selected", name)
		}
	}
	if !strings.Contains(fmt.Sprint(otphttp.SigninLocalizationConfig{}), "redacted") {
		t.Fatal("empty localization configuration formatted")
	}
}

func TestRecoveryCoverageRefusesMalformedFlowPossession(t *testing.T) {
	c, owner, body, _ := recoveryFixture(t)
	h, err := otphttp.NewSigninRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := recoveryRequest(body)
	r.Header.Del("Cookie")
	r.AddCookie(
		&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 42) + "B"},
	)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if out := signinReply(t, w); w.Code != 400 ||
		out.Error != "invalid_request" ||
		out.CommitOutcome != "none" ||
		owner.calls != 0 {
		t.Fatal("malformed recovery flow possession was admitted", w.Code, out)
	}
}
