package otphttp_test

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// serveSend runs one email-signin Send request and decodes its closed reply.
func serveSend(
	t *testing.T,
	h http.Handler,
	r *http.Request,
) (int, otphttp.SendResponse, http.Header) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.SendResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("non-JSON send response", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("send response set a cookie or was cacheable")
	}
	return w.Code, out, w.Header()
}

func withSendBody(r *http.Request, body string) *http.Request {
	r = r.Clone(r.Context())
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	return r
}

func TestSendRefusesMalformedInputBeforeTheOwner(t *testing.T) {
	long := strings.Repeat("a", 63)
	rows := []struct {
		name string
		edit func(*http.Request) *http.Request
	}{
		{
			"missing idempotency",
			func(r *http.Request) *http.Request {
				r.Header.Del("Idempotency-Key")
				return r
			},
		},
		{
			"plain http",
			func(r *http.Request) *http.Request {
				r.TLS = nil
				return r
			},
		},
		{
			"malformed flow",
			func(r *http.Request) *http.Request {
				return withSendBody(
					r,
					`{"flowID":"not-a-flow","email":"user@example.test"}`,
				)
			},
		},
		{
			"malformed email",
			func(r *http.Request) *http.Request {
				return withSendBody(
					r,
					`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"not an address"}`,
				)
			},
		},
		{
			"overlong destination",
			func(r *http.Request) *http.Request {
				return withSendBody(
					r,
					`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"`+
						strings.Repeat("u", 64)+
						"@"+
						long+
						"."+
						long+
						"."+
						long+
						"."+
						long+
						`.test"}`,
				)
			},
		},
	}
	for _, row := range rows {
		c, owner, r := sendFixture(t)
		h, err := otphttp.NewEmailSigninSendHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		status, out, _ := serveSend(t, h, row.edit(r))
		if status != 400 ||
			out.Error != "invalid_request" ||
			out.CommitOutcome != "none" ||
			out.CommandID != "" ||
			out.Accepted ||
			owner.calls != 0 {
			t.Fatal(
				"malformed send input was not refused exactly",
				row.name,
				status,
				out,
			)
		}
	}
}

// cancellingBody cancels the request while the JSON body is being read.
type cancellingBody struct {
	cancel context.CancelFunc
}

func (b cancellingBody) Read([]byte) (int, error) {
	b.cancel()
	return 0, context.Canceled
}

func (cancellingBody) Close() error {
	return nil
}

func TestSendReportsCancellationDuringDecodeAsUnavailable(t *testing.T) {
	c, owner, r := sendFixture(t)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.Clone(ctx)
	r.Body = cancellingBody{cancel}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable ||
		owner.calls != 0 ||
		len(w.Result().Cookies()) != 0 {
		t.Fatal(
			"a send cancelled during decode was not unavailable",
			w.Code,
			w.Body.String(),
		)
	}
}

func TestSendRefusesAMalformedOwnerCommand(t *testing.T) {
	c, owner, r := sendFixture(t)
	owner.result = otp.SendResult{
		CommandID: "not-a-command",
		Outcome:   identity.CommitOutcomeCommitted,
	}
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	status, out, _ := serveSend(t, h, r)
	if status != 503 ||
		out.Error != "unavailable" ||
		out.CommitOutcome != "unknown" ||
		out.CommandID != "" ||
		out.Accepted ||
		owner.calls != 1 {
		t.Fatal("a malformed owner command was echoed or accepted", status, out)
	}
}

func TestSendConstructorsRefuseIncompleteConfiguration(t *testing.T) {
	c, _, _ := sendFixture(t)
	other, _ := session.NewCookiePolicy(
		session.CookieConfig{Name: "__Host-identity_other", SameSite: http.SameSiteLaxMode},
	)
	for i, edit := range []func(
		*otphttp.EmailSigninSendConfig,
	){
		func(c *otphttp.EmailSigninSendConfig) {
			c.Origin = "ftp://tenant.example"
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.FlowCookie = other
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.FlowCookie = session.CookiePolicy{}
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.TargetID = "identity.otp signin"
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.TargetID = "identity.otp.\x01"
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.TargetID = ""
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.TargetID = strings.Repeat("t", 257)
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.TargetID = "identity.otp.\xff"
		},
		func(c *otphttp.EmailSigninSendConfig) {
			c.Network.TenantHosts = nil
		},
	} {
		bad := c
		edit(&bad)
		if h, err := otphttp.NewEmailSigninSendHandler(bad); h != nil || err == nil {
			t.Fatal("incomplete send configuration was admitted", i)
		}
		if _, err := otphttp.NewEmailSigninSendFeature(bad); err == nil {
			t.Fatal("incomplete send feature was selected", i)
		}
		signin, _, _ := fixture(t)
		recovery, _, _, _ := recoveryFixture(t)
		if _, err := otphttp.NewEmailSigninFeature(bad, signin, recovery); err == nil {
			t.Fatal("incomplete combined email feature was selected", i)
		}
	}
	invalid := []identityhttp.MiddlewareDescriptor{{}}
	if h, err := otphttp.NewEmailSigninSendHandlerWithMiddleware(c, invalid); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor built a send handler", err)
	}
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := h.(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	}).WithOperationMiddleware(invalid)
	if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor bound the send route", err)
	}
}

func TestSendConfigurationAndStateRefuseSerialization(t *testing.T) {
	c, _, _ := sendFixture(t)
	if data, err := json.Marshal(c); err == nil || data != nil {
		t.Fatal("send configuration serialized")
	}
	if data, err := c.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) || data != nil {
		t.Fatal("send configuration text-serialized")
	}
	var state otphttp.SendState
	if data, err := state.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) || data != nil {
		t.Fatal("send state text-serialized")
	}
	if out, attempted := state.Attempt(); attempted || out != (otphttp.SendResponse{CommitOutcome: "none"}) {
		t.Fatal("a zero send state claimed an attempt", out, attempted)
	}
	localization := sendLocalization(t)
	if got := fmt.Sprint(localization); got != "otphttp.SendLocalizationConfig(redacted)" {
		t.Fatal("send localization configuration formatted its catalogs", got)
	}
	if data, err := json.Marshal(localization); err == nil || data != nil {
		t.Fatal("send localization configuration serialized")
	}
	if data, err := localization.MarshalText(); !errors.Is(err, identityhttp.ErrInvalidInput) || data != nil {
		t.Fatal("send localization configuration text-serialized")
	}
}

func TestSendDeliveryLocalesReselectAndRedact(t *testing.T) {
	c, owner, r := sendFixture(t)
	native := &deliveryLocaleSendOwner{sendOwner: owner}
	c.Service = native
	if _, err := otphttp.SelectEmailSigninSendDeliveryLocales(
		c,
		[]string{strings.Repeat("a", 36)},
	); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an overlong delivery locale was selected", err)
	}
	first, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, []string{"en", "fi"})
	if err != nil {
		t.Fatal(err)
	}
	// Re-selection replaces only the policy and keeps the original owner.
	second, err := otphttp.SelectEmailSigninSendDeliveryLocales(first, []string{"sv"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := otphttp.NewEmailSigninSendHandler(second)
	if err != nil {
		t.Fatal(err)
	}
	for _, language := range []string{"fi", "sv"} {
		r := r.Clone(r.Context())
		r.Header.Set("Accept-Language", language)
		r.Body = io.NopCloser(
			strings.NewReader(
				`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@faß.de"}`,
			),
		)
		calls, selected := owner.calls, native.selectedCalls
		status, out, _ := serveSend(t, h, r)
		if status != 202 || !out.Accepted || owner.calls != calls+1 {
			t.Fatal("reselected delivery locales lost the send", language, status, out)
		}
		if language == "fi" && native.selectedCalls != selected {
			t.Fatal("a replaced delivery locale was still selected")
		}
		if language == "sv" &&
			(native.selectedCalls != selected+1 ||
				len(native.locales) != 1 ||
				native.locales[0] != "sv") {
			t.Fatal("the reselected delivery locale was not used", native.locales)
		}
	}
	selection := second.Service
	if got := fmt.Sprint(selection); got != "otphttp.sendDeliverySelection(redacted)" {
		t.Fatal("delivery selection formatted its owner", got)
	}
	if data, err := json.Marshal(selection); err == nil || data != nil {
		t.Fatal("delivery selection serialized")
	}
	if data, err := selection.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) || data != nil {
		t.Fatal("delivery selection text-serialized")
	}
	if got := selection.(slog.LogValuer).LogValue().String(); got != "otphttp.sendDeliverySelection(redacted)" {
		t.Fatal("delivery selection logged its owner", got)
	}
}
