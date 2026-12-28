package sessionhttp_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const redactionCanary = "redaction-canary-secret"

// fillRedactionCanary sets every settable string field reachable through
// exported struct fields to the canary, so a diagnostic that printed a field
// would carry it.
func fillRedactionCanary(v reflect.Value, depth int) (filled int) {
	if depth > 3 {
		return 0
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0
	}
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if !f.CanSet() {
			continue
		}
		switch f.Kind() {
		case reflect.String:
			f.SetString(redactionCanary)
			filled++
		case reflect.Struct:
			filled += fillRedactionCanary(f, depth+1)
		}
	}
	return filled
}

// Every request, result, state and configuration type that carries
// credentials, custody or personal data redacts itself in every fmt verb and
// slog, and refuses implicit JSON and text serialization.
func TestSessionHTTPValuesRedactAndRefuseSerialization(t *testing.T) {
	canaries := 0
	defer func() {
		if !t.Failed() && canaries == 0 {
			t.Fatal("no field carried the canary, so redaction was never exercised")
		}
	}()
	for _, c := range []struct {
		name                                        string
		value                                       any
		formats, marshalJSON, marshalText, logValue bool
		jsonErr                                     error
	}{
		{"AccountSetBrowserCookieCodec", &sessionhttp.AccountSetBrowserCookieCodec{}, true, true, true, false, session.ErrSecretSerialization},
		{"AccountSetBrowserCookie", sessionhttp.AccountSetBrowserCookie{}, true, true, true, false, session.ErrSecretSerialization},
		{"AccountSetEnrollmentInput", sessionhttp.AccountSetEnrollmentInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AccountSetRebindInput", sessionhttp.AccountSetRebindInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AccountSetSelectionInput", sessionhttp.AccountSetSelectionInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AdminSessionRevokeAllInput", sessionhttp.AdminSessionRevokeAllInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AdminSessionRevokeInput", sessionhttp.AdminSessionRevokeInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AdminUserAnonymizeInput", sessionhttp.AdminUserAnonymizeInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AdminUserCreateInput", sessionhttp.AdminUserCreateInput{}, true, true, false, false, session.ErrSecretSerialization},
		{"AdminUserGetInput", sessionhttp.AdminUserGetInput{}, true, true, false, false, session.ErrSecretSerialization},
		{"AdminUserListInput", sessionhttp.AdminUserListInput{}, true, true, false, false, session.ErrSecretSerialization},
		{"AdminUserStatusInput", sessionhttp.AdminUserStatusInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AdminUserUpdateInput", sessionhttp.AdminUserUpdateInput{}, true, true, false, false, session.ErrSecretSerialization},
		{"AuditExportInput", sessionhttp.AuditExportInput{}, true, true, true, true, session.ErrSecretSerialization},
		{"AuditGetInput", sessionhttp.AuditGetInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AuditLegalHoldInput", sessionhttp.AuditLegalHoldInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AuditListInput", sessionhttp.AuditListInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AuditRetentionPolicyUpdateInput", sessionhttp.AuditRetentionPolicyUpdateInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"AuditSearchInput", sessionhttp.AuditSearchInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"BearerAuthorization", sessionhttp.BearerAuthorization{}, true, true, true, false, session.ErrSecretSerialization},
		{"BearerAuthorizeInput", sessionhttp.BearerAuthorizeInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"CookieLabelUpdateRequest", sessionhttp.CookieLabelUpdateRequest{}, true, true, true, false, session.ErrSecretSerialization},
		{"DeletionConfirmInput", sessionhttp.DeletionConfirmInput{}, true, true, true, true, session.ErrSecretSerialization},
		{"DeletionRequestInput", sessionhttp.DeletionRequestInput{}, true, true, true, true, session.ErrSecretSerialization},
		{"DeletionRequestOutcome", sessionhttp.DeletionRequestOutcome{}, true, true, false, false, session.ErrSecretSerialization},
		{"DurableLastLoginMethodChangeRequest", sessionhttp.DurableLastLoginMethodChangeRequest{}, true, true, true, false, session.ErrSecretSerialization},
		{"GetEnrichmentConfig", sessionhttp.GetEnrichmentConfig{}, true, true, true, false, session.ErrSecretSerialization},
		{"GetEnrichmentResponse", sessionhttp.GetEnrichmentResponse{}, true, false, false, false, session.ErrSecretSerialization},
		{"GetState", sessionhttp.GetState{}, true, true, true, false, session.ErrSecretSerialization},
		{"LocalePreferenceGetInput", sessionhttp.LocalePreferenceGetInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"LocalePreferenceSetInput", sessionhttp.LocalePreferenceSetInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"PreAuthConfig", sessionhttp.PreAuthConfig{}, true, true, true, false, session.ErrSecretSerialization},
		{"PreAuthMethod", sessionhttp.PreAuthMethod{}, true, true, true, false, session.ErrSecretSerialization},
		{"PreAuthState", sessionhttp.PreAuthState{}, true, true, true, false, session.ErrSecretSerialization},
		{"PrivacyArchiveHoldInput", sessionhttp.PrivacyArchiveHoldInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"PrivacyDownloadInput", sessionhttp.PrivacyDownloadInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"PrivacyDownloadIssueInput", sessionhttp.PrivacyDownloadIssueInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"PrivacyDownloadIssueResult", sessionhttp.PrivacyDownloadIssueResult{}, false, true, false, false, session.ErrSecretSerialization},
		{"PrivacyDownloadResult", sessionhttp.PrivacyDownloadResult{}, false, true, false, false, session.ErrSecretSerialization},
		{"PrivacyExportCancelInput", sessionhttp.PrivacyExportCancelInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"PrivacyExportRequestInput", sessionhttp.PrivacyExportRequestInput{}, true, true, true, true, session.ErrSecretSerialization},
		{"PrivacyExportStatusInput", sessionhttp.PrivacyExportStatusInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"ProfileFieldView", sessionhttp.ProfileFieldView{}, true, false, false, false, session.ErrSecretSerialization},
		{"ProfileGetConfig", sessionhttp.ProfileGetConfig{}, true, true, true, false, identityhttp.ErrInvalidInput},
		{"ProfileView", sessionhttp.ProfileView{}, true, false, false, false, session.ErrSecretSerialization},
		{"SelfRevokeInput", sessionhttp.SelfRevokeInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"SelfRevokeSetInput", sessionhttp.SelfRevokeSetInput{}, true, true, true, false, session.ErrSecretSerialization},
		{"SignOutState", sessionhttp.SignOutState{}, true, true, true, false, session.ErrSecretSerialization},
		{"SSORecoveryPreAuthConfig", sessionhttp.SSORecoveryPreAuthConfig{}, true, true, true, false, session.ErrSecretSerialization},
		{"SSORecoveryPreAuthRequest", sessionhttp.SSORecoveryPreAuthRequest{}, true, true, true, false, session.ErrSecretSerialization},
		{"SSORecoveryPreAuthResult", sessionhttp.SSORecoveryPreAuthResult{}, true, true, true, false, session.ErrSecretSerialization},
		{"TransferConsumeInput", sessionhttp.TransferConsumeInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"TransferConsumption", sessionhttp.TransferConsumption{}, false, true, false, false, session.ErrSecretSerialization},
		{"TransferGenerateInput", sessionhttp.TransferGenerateInput{}, false, true, false, false, session.ErrSecretSerialization},
		{"TransferGeneration", sessionhttp.TransferGeneration{}, false, true, false, false, session.ErrSecretSerialization},
	} {
		t.Run(c.name, func(t *testing.T) {
			value := reflect.New(reflect.TypeOf(c.value)).Elem()
			value.Set(reflect.ValueOf(c.value))
			if value.Kind() == reflect.Pointer {
				copied := reflect.New(value.Type().Elem())
				copied.Elem().Set(value.Elem())
				value = copied
			}
			canaries += fillRedactionCanary(value, 0)
			v := value.Interface()
			want := "sessionhttp." + c.name + "(redacted)"
			if c.formats {
				// A Formatter renders every verb itself; a Stringer and
				// GoStringer back the string verbs.
				verbs := []string{"%v", "%+v", "%#v", "%s"}
				if _, ok := v.(fmt.Formatter); ok {
					verbs = append(verbs, "%q", "%x", "%d")
				}
				for _, verb := range verbs {
					if got := fmt.Sprintf(verb, v); got != want {
						t.Fatalf("%s rendered %q, want %q", verb, got, want)
					}
				}
			}
			if c.logValue {
				valuer, ok := v.(slog.LogValuer)
				if !ok || valuer.LogValue().String() != want {
					t.Fatal("slog value is not the redacted form", ok)
				}
			}
			if stringer, ok := v.(fmt.GoStringer); ok && stringer.GoString() != want {
				t.Fatal("GoString is not the redacted form", stringer.GoString())
			}
			if c.marshalJSON {
				out, err := json.Marshal(v)
				if out != nil || !errors.Is(err, c.jsonErr) || strings.Contains(fmt.Sprint(err), redactionCanary) {
					t.Fatal("JSON serialization was not refused", string(out), err)
				}
			}
			if c.marshalText {
				marshaler, ok := v.(encoding.TextMarshaler)
				if !ok {
					t.Fatal("no text marshaler")
				}
				out, err := marshaler.MarshalText()
				if out != nil || !errors.Is(err, c.jsonErr) {
					t.Fatal("text serialization was not refused", string(out), err)
				}
			}
		})
	}
}
