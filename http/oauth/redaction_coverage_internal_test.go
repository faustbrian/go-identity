package oauthhttp

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Every transport input, result and delivery holder refuses implicit
// disclosure through each interface it implements; the failure types
// report a fixed message.
func TestTransportValuesRefuseImplicitDisclosure(t *testing.T) {
	for _, value := range []any{
		&oneTapStartDelivery{},
		&sharedCallbackDelivery{},
		AccountListConfig{},
		AccountUnlinkConfig{},
		FormPostCallbackConfig{},
		LinkTokenConfig{},
		LogoutConfig{},
		OneTapAssertionCallbackConfig{},
		OneTapCallbackConfig{},
		OneTapRedirectCallbackConfig{},
		OneTapRedirectStartConfig{},
		OneTapStartConfig{},
		PopupCompleteConfig{},
		ProviderAccessTokenConfig{},
		ProviderInfoConfig{},
		ProviderRefreshConfig{},
		ProxyForwardConfig{},
		ProxyPreviewConfig{},
		SigninCallbackConfig{},
		SigninStartConfig{},
		SigninTokenConfig{},
		Config{},
		AccountUnlinkInput{},
		LogoutCompleteInput{},
		LogoutResult{},
		LogoutStartInput{},
		OneTapAssertionHTTPInput{},
		OneTapCallbackHTTPInput{},
		OneTapLinkSession{},
		OneTapRedirectCallbackHTTPInput{},
		OneTapRedirectStartHTTPResult{},
		OneTapStartHTTPResult{},
		ProviderAccessTokenInput{},
		ProviderInfoInput{},
		ProviderInfoResult{},
		ProviderListConfig{},
		ProviderListLocalizationConfig{},
		ProviderRefreshInput{},
		proxyForwardState{},
	} {
		t.Run(reflect.TypeOf(value).String(), func(t *testing.T) {
			checked := 0
			if _, ok := value.(fmt.Formatter); ok {
				checked++
				if got := fmt.Sprintf("%v|%+v|%#v|%s", value, value, value, value); strings.Count(got, "redacted") != 4 {
					t.Fatal("fmt did not redact every verb", got)
				}
			}
			if v, ok := value.(json.Marshaler); ok {
				checked++
				if raw, err := v.MarshalJSON(); err == nil || raw != nil {
					t.Fatal("JSON marshalling was not refused")
				}
			}
			if v, ok := value.(encoding.TextMarshaler); ok {
				checked++
				if raw, err := v.MarshalText(); err == nil || raw != nil {
					t.Fatal("text marshalling was not refused")
				}
			}
			if checked == 0 {
				t.Fatal("the type implements no redaction interface")
			}
		})
	}
	for err, want := range map[error]string{
		accountListFailure{code: "denied"}:    "denied",
		providerListRejection{code: "denied"}: "denied",
		providerRateFailure{}:                 "identity.http.rate_limited",
	} {
		if err.Error() != want {
			t.Fatal("failure text is not its code", err.Error())
		}
	}
}
