package postgres

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestKeyHoldersLogTheirRedactedForm pins that each key holder logs only
// its redacted Format, through slog's text and JSON handlers.
func TestKeyHoldersLogTheirRedactedForm(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		CoordinatorConfig{},
		EmailAnonymizationRetirementConfig{},
		EmailAttachmentDomain{},
		EmailAttachmentDomainConfig{},
		EmailDeletionRetirementConfig{},
		EmailDeliveryMetadataIntentRead{},
		KernelAuthorityKeySet{},
		MagicLinkRegistrationDomain{},
		MagicLinkRegistrationDomainConfig{},
		OAuthSignupDomain{},
		OAuthSignupDomainConfig{},
		PasswordRegistrationDomain{},
		PasswordRegistrationDomainConfig{},
		PhoneEnrollmentDomain{},
		PhoneEnrollmentDomainConfig{},
		PhoneLifecycleConfig{},
		PrivacyExportUnitOfWork{},
		PrivacyExportUnitOfWorkConfig{},
		PrivacyExportWorkerFragmentReaderConfig{},
		SSOOAuth2JITDomainConfig{},
		SSOOIDCJITDomain{},
		SSOOIDCJITDomainConfig{},
		SSOSAMLJITDomainConfig{},
		UsernameRenameDomain{},
		UsernameRenameDomainConfig{},
		identifierMutationPolicy{},
	} {
		want := fmt.Sprint(value)
		if got := slog.AnyValue(value).Resolve(); got.Kind() != slog.KindString || got.String() != want {
			t.Errorf("%T LogValue = %v, want the string %q", value, got, want)
		}
		quoted, _ := json.Marshal(want)
		var structured bytes.Buffer
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("m", "v", value)
		if !strings.Contains(structured.String(), `"v":`+string(quoted)) {
			t.Errorf("%T slog json = %q, want %s", value, structured.String(), quoted)
		}
	}
}

// TestKeyHoldersRefuseText pins that each key holder's text encoding
// answers as its JSON encoding does, refusing where that refuses.
func TestKeyHoldersRefuseText(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		CoordinatorConfig{},
		EmailAttachmentDomain{},
		EmailAttachmentDomainConfig{},
		MagicLinkRegistrationDomain{},
		MagicLinkRegistrationDomainConfig{},
		OAuthSignupDomain{},
		OAuthSignupDomainConfig{},
		PasswordRegistrationDomain{},
		PasswordRegistrationDomainConfig{},
		PhoneEnrollmentDomain{},
		PhoneEnrollmentDomainConfig{},
		PrivacyExportUnitOfWork{},
		PrivacyExportUnitOfWorkConfig{},
		PrivacyExportWorkerFragmentReaderConfig{},
		SSOOAuth2JITDomainConfig{},
		SSOOIDCJITDomain{},
		SSOOIDCJITDomainConfig{},
		UsernameRenameDomain{},
		UsernameRenameDomainConfig{},
		identifierMutationPolicy{},
	} {
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Errorf("%T has no MarshalText", value)
			continue
		}
		got, gotErr := text.MarshalText()
		want, wantErr := value.(json.Marshaler).MarshalJSON()
		if !bytes.Equal(got, want) || !errors.Is(gotErr, wantErr) {
			t.Errorf("%T MarshalText = %q, %v; MarshalJSON = %q, %v", value, got, gotErr, want, wantErr)
		}
	}
}

// TestKeyHoldersRefuseJSON pins the refusals added for key holders that
// had none.
func TestKeyHoldersRefuseJSON(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		identifierMutationPolicy{},
	} {
		if out, err := json.Marshal(value); out != nil || err == nil {
			t.Errorf("%T json.Marshal = %q, %v", value, out, err)
		}
	}
}
