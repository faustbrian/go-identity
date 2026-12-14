package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-identity/oauth"
)

func TestOIDCAuthorizationWithOptionsPreservesDefaultBytes(t *testing.T) {
	profile := queryProfile()
	profile.ClientID = "client:+ value"
	profile.Scopes = []string{"email", "openid", "profile"}
	parameters := oidcAuthorizationParameters()
	original, err := oauth.OIDCAuthorization(t.Context(), profile, parameters)
	if err != nil {
		t.Fatal(err)
	}
	request, err := oauth.OIDCAuthorizationWithOptions(t.Context(), profile, parameters, oauth.OIDCAuthorizationOptions{})
	if err != nil || request.URL() != original.URL() {
		t.Fatal("zero options changed the original authorization bytes", err)
	}
}

func TestOIDCAuthorizationOptionsValidateUsesTheRenderingPolicy(t *testing.T) {
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"zero": {}, "silent": {Prompt: "none"}, "login": {Prompt: "login"},
		"combined":      {Prompt: "consent select_account login"},
		"exact hint":    {LoginHint: " exact é+identifier &value% "},
		"hint boundary": {LoginHint: strings.Repeat("é", 512)},
	} {
		t.Run(name, func(t *testing.T) {
			original := options
			if err := options.Validate(); err != nil {
				t.Fatal("valid configured options rejected", err)
			}
			if options != original {
				t.Fatal("validation normalized or changed the configured options")
			}
			if _, err := oauth.OIDCAuthorizationWithOptions(t.Context(), queryProfile(), oidcAuthorizationParameters(), options); err != nil {
				t.Fatal("renderer disagreed with the public options validator", err)
			}
		})
	}
	for name, options := range map[string]oauth.OIDCAuthorizationOptions{
		"unknown": {Prompt: "create"}, "case": {Prompt: "Login"},
		"duplicate": {Prompt: "login login"}, "none combined": {Prompt: "none login"},
		"spaces": {Prompt: "login  consent"}, "tab": {Prompt: "login\tconsent"},
		"oversized prompt": {Prompt: strings.Repeat("login ", 100)},
		"oversized hint":   {LoginHint: strings.Repeat("a", 1025)},
		"invalid UTF-8":    {LoginHint: "private-hint\xff"}, "control": {LoginHint: "private-hint\u0085"},
	} {
		t.Run(name, func(t *testing.T) {
			err := options.Validate()
			var classified *oauth.Error
			if !errors.As(err, &classified) || classified.Kind() != oauth.InvalidInput || strings.Contains(err.Error(), "private-hint") {
				t.Fatal("invalid options lost their redacted typed error")
			}
			requireOIDCAuthorizationOptionsError(t, t.Context(), queryProfile(), oidcAuthorizationParameters(), options, oauth.InvalidInput)
		})
	}
}

func TestOIDCAuthorizationWithOptionsAddsOnlyConfiguredHints(t *testing.T) {
	profile := queryProfile()
	profile.Scopes = []string{"openid", "email"}
	parameters := oidcAuthorizationParameters()
	original, err := oauth.OIDCAuthorization(t.Context(), profile, parameters)
	if err != nil {
		t.Fatal(err)
	}
	options := oauth.OIDCAuthorizationOptions{
		Prompt: "consent select_account login", LoginHint: " exact é+name@example.test &scope=admin#fragment% ",
	}
	request, err := oauth.OIDCAuthorizationWithOptions(t.Context(), profile, parameters, options)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(request.URL())
	if err != nil {
		t.Fatal(err)
	}
	want, err := url.Parse(original.URL())
	if err != nil {
		t.Fatal(err)
	}
	query := want.Query()
	query.Set("prompt", options.Prompt)
	query.Set("login_hint", options.LoginHint)
	if parsed.Scheme != want.Scheme || parsed.Host != want.Host || parsed.Path != want.Path || parsed.Fragment != "" || !reflect.DeepEqual(parsed.Query(), query) {
		t.Fatal("configured hints changed a pinned request fact or became query parameters")
	}
	frozen := request.URL()
	options.Prompt, options.LoginHint = "none", "replacement"
	profile.Scopes[1] = "replacement-scope"
	if request.URL() != frozen {
		t.Fatal("later configuration mutation changed the rendered request")
	}
	ordinary, err := oauth.OIDCAuthorization(t.Context(), queryProfile(), parameters)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryURL, err := url.Parse(ordinary.URL())
	if err != nil || ordinaryURL.Query().Has("prompt") || ordinaryURL.Query().Has("login_hint") {
		t.Fatal("configured options leaked into ordinary authorization", err)
	}
}

func TestOIDCAuthorizationWithOptionsAcceptsCorePromptsAndExactHint(t *testing.T) {
	for _, prompt := range []string{"", "none", "login", "consent", "select_account", "login consent", "select_account consent login"} {
		t.Run(prompt, func(t *testing.T) {
			options := oauth.OIDCAuthorizationOptions{Prompt: prompt}
			request, err := oauth.OIDCAuthorizationWithOptions(t.Context(), queryProfile(), oidcAuthorizationParameters(), options)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(request.URL())
			if err != nil || parsed.Query().Get("prompt") != prompt || parsed.Query().Has("prompt") != (prompt != "") || parsed.Query().Has("login_hint") {
				t.Fatal("prompt was normalized, omitted or combined with an unconfigured hint", err)
			}
		})
	}
	for _, hint := range []string{"", "+358 123456", " exact identifier ", "élève@example.test", strings.Repeat("a", 1024), strings.Repeat("é", 512)} {
		request, err := oauth.OIDCAuthorizationWithOptions(t.Context(), queryProfile(), oidcAuthorizationParameters(), oauth.OIDCAuthorizationOptions{LoginHint: hint})
		if err != nil {
			t.Fatal("bounded login hint was rejected", err)
		}
		parsed, err := url.Parse(request.URL())
		if err != nil || parsed.Query().Get("login_hint") != hint || parsed.Query().Has("login_hint") != (hint != "") || parsed.Query().Has("prompt") {
			t.Fatal("login hint was normalized, omitted or combined with an unconfigured prompt", err)
		}
	}
}

func requireOIDCAuthorizationOptionsError(t *testing.T, ctx context.Context, profile oauth.ProviderProfile, parameters oauth.AuthorizationParameters, options oauth.OIDCAuthorizationOptions, kind oauth.ErrorKind) error {
	t.Helper()
	request, err := oauth.OIDCAuthorizationWithOptions(ctx, profile, parameters, options)
	var classified *oauth.Error
	if !errors.As(err, &classified) || classified.Kind() != kind || request.URL() != "" {
		t.Fatal("rejected options retained an authorization URL or lost classification")
	}
	if strings.Contains(err.Error(), "private-hint") {
		t.Fatal("error exposed the configured login hint")
	}
	return err
}

func TestOIDCAuthorizationWithOptionsRejectsInvalidConfiguration(t *testing.T) {
	for name, prompt := range map[string]string{
		"unknown": "create", "case": "Login", "leading space": " login", "trailing space": "login ",
		"repeated space": "login  consent", "tab": "login\tconsent", "duplicate": "login login",
		"none with login": "none login", "login with none": "login none", "repeated none": "none none",
		"query-shaped": "login&scope=admin", "oversized": strings.Repeat("login ", 100),
	} {
		t.Run(name, func(t *testing.T) {
			requireOIDCAuthorizationOptionsError(t, t.Context(), queryProfile(), oidcAuthorizationParameters(), oauth.OIDCAuthorizationOptions{Prompt: prompt, LoginHint: "private-hint"}, oauth.InvalidInput)
		})
	}
	for name, hint := range map[string]string{
		"too long": strings.Repeat("a", 1025), "multibyte too long": strings.Repeat("é", 513),
		"invalid UTF-8": "private-hint\xff", "NUL": "private-hint\x00", "newline": "private-hint\n",
		"DEL": "private-hint\x7f", "unicode control": "private-hint\u0085",
	} {
		t.Run(name, func(t *testing.T) {
			requireOIDCAuthorizationOptionsError(t, t.Context(), queryProfile(), oidcAuthorizationParameters(), oauth.OIDCAuthorizationOptions{LoginHint: hint}, oauth.InvalidInput)
		})
	}
}

func TestOIDCAuthorizationWithOptionsRetainsStaticProfileAndCancellationChecks(t *testing.T) {
	options := oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "private-hint"}
	for name, change := range map[string]func(*oauth.ProviderProfile){
		"zero":              func(p *oauth.ProviderProfile) { *p = oauth.ProviderProfile{} },
		"insecure issuer":   func(p *oauth.ProviderProfile) { p.Issuer = "http://issuer.example" },
		"endpoint query":    func(p *oauth.ProviderProfile) { p.AuthorizationEndpoint += "?prompt=none" },
		"insecure redirect": func(p *oauth.ProviderProfile) { p.RedirectURI = "http://app.example/callback" },
		"fragment":          func(p *oauth.ProviderProfile) { p.ResponseMode = "fragment" },
		"form post":         func(p *oauth.ProviderProfile) { p.ResponseMode = "form_post" },
		"JWT mode":          func(p *oauth.ProviderProfile) { p.ResponseMode = "query.jwt" },
		"scope":             func(p *oauth.ProviderProfile) { p.Scopes = []string{"email"} },
		"PKCE":              func(p *oauth.ProviderProfile) { p.PKCEMethod = "plain" },
		"nonce":             func(p *oauth.ProviderProfile) { p.NonceRequired = false },
		"Google":            func(p *oauth.ProviderProfile) { p.Issuer, p.GoogleAccounts = googleIssuer, true },
	} {
		t.Run(name, func(t *testing.T) {
			profile := queryProfile()
			change(&profile)
			requireOIDCAuthorizationOptionsError(t, t.Context(), profile, oidcAuthorizationParameters(), options, oauth.InvalidInput)
		})
	}
	for _, change := range []func(*oauth.AuthorizationParameters){
		func(p *oauth.AuthorizationParameters) { p.State = "" },
		func(p *oauth.AuthorizationParameters) { p.Nonce = "" },
		func(p *oauth.AuthorizationParameters) { p.PKCEChallenge = "" },
	} {
		parameters := oidcAuthorizationParameters()
		change(&parameters)
		requireOIDCAuthorizationOptionsError(t, t.Context(), queryProfile(), parameters, options, oauth.InvalidInput)
	}
	requireOIDCAuthorizationOptionsError(t, nil, queryProfile(), oidcAuthorizationParameters(), options, oauth.InvalidInput)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	err := requireOIDCAuthorizationOptionsError(t, cancelled, queryProfile(), oidcAuthorizationParameters(), options, oauth.Unavailable)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("configured authorization lost cancellation cause")
	}
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	err = requireOIDCAuthorizationOptionsError(t, expired, queryProfile(), oidcAuthorizationParameters(), options, oauth.Unavailable)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("configured authorization lost deadline cause")
	}
	err = requireOIDCAuthorizationOptionsError(t, cancelled, queryProfile(), oidcAuthorizationParameters(), oauth.OIDCAuthorizationOptions{Prompt: "none login"}, oauth.InvalidInput)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("invalid configured options lost the original cancellation cause")
	}
}

func TestOIDCAuthorizationOptionsRedactConfiguredLoginHint(t *testing.T) {
	options := oauth.OIDCAuthorizationOptions{Prompt: "login", LoginHint: "private-hint"}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, options), "private-hint") {
			t.Fatal("formatting exposed the configured login hint")
		}
	}
	if raw, err := json.Marshal(options); err == nil || len(raw) != 0 {
		t.Fatal("JSON serialization exposed configured options")
	}
	if raw, err := options.MarshalText(); err == nil || len(raw) != 0 {
		t.Fatal("text serialization exposed configured options")
	}
}
