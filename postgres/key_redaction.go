package postgres

import (
	"fmt"
	identity "github.com/faustbrian/go-identity"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x CoordinatorConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x CoordinatorConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x EmailAnonymizationRetirementConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x EmailAttachmentDomain) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailAttachmentDomain) MarshalText() ([]byte, error)       { return x.MarshalJSON() }
func (x EmailAttachmentDomainConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailAttachmentDomainConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x EmailDeletionRetirementConfig) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x EmailDeliveryMetadataIntentRead) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x KernelAuthorityKeySet) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x MagicLinkRegistrationDomain) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x MagicLinkRegistrationDomain) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x MagicLinkRegistrationDomainConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x MagicLinkRegistrationDomainConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x OAuthSignupDomain) LogValue() slog.Value                         { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthSignupDomain) MarshalText() ([]byte, error)                 { return x.MarshalJSON() }
func (x OAuthSignupDomainConfig) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x OAuthSignupDomainConfig) MarshalText() ([]byte, error)           { return x.MarshalJSON() }
func (x PasswordRegistrationDomain) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x PasswordRegistrationDomain) MarshalText() ([]byte, error)        { return x.MarshalJSON() }
func (x PasswordRegistrationDomainConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PasswordRegistrationDomainConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PhoneEnrollmentDomain) LogValue() slog.Value                    { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneEnrollmentDomain) MarshalText() ([]byte, error)            { return x.MarshalJSON() }
func (x PhoneEnrollmentDomainConfig) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneEnrollmentDomainConfig) MarshalText() ([]byte, error)      { return x.MarshalJSON() }
func (x PhoneLifecycleConfig) LogValue() slog.Value                     { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyExportUnitOfWork) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyExportUnitOfWork) MarshalText() ([]byte, error)          { return x.MarshalJSON() }
func (x PrivacyExportUnitOfWorkConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyExportUnitOfWorkConfig) MarshalText() ([]byte, error)    { return x.MarshalJSON() }
func (x PrivacyExportWorkerFragmentReaderConfig) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PrivacyExportWorkerFragmentReaderConfig) MarshalText() ([]byte, error) {
	return x.MarshalJSON()
}
func (x SSOOAuth2JITDomainConfig) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x SSOOAuth2JITDomainConfig) MarshalText() ([]byte, error)   { return x.MarshalJSON() }
func (x SSOOIDCJITDomain) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x SSOOIDCJITDomain) MarshalText() ([]byte, error)           { return x.MarshalJSON() }
func (x SSOOIDCJITDomainConfig) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x SSOOIDCJITDomainConfig) MarshalText() ([]byte, error)     { return x.MarshalJSON() }
func (x SSOSAMLJITDomainConfig) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameDomain) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameDomain) MarshalText() ([]byte, error)       { return x.MarshalJSON() }
func (x UsernameRenameDomainConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x UsernameRenameDomainConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x identifierMutationPolicy) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (identifierMutationPolicy) MarshalJSON() ([]byte, error)     { return nil, identity.ForbiddenError{} }
func (x identifierMutationPolicy) MarshalText() ([]byte, error)   { return x.MarshalJSON() }

// Services and states below now redact by value as well as by pointer.
func (x EmailAnonymizationRetirementDomain) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (EmailAnonymizationRetirementDomain) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (x EmailAnonymizationRetirementDomain) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x EmailDeletionRetirementDomain) LogValue() slog.Value              { return slog.StringValue(fmt.Sprint(x)) }
func (EmailDeletionRetirementDomain) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (x EmailDeletionRetirementDomain) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PhoneLifecycleContributor) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (PhoneLifecycleContributor) MarshalJSON() ([]byte, error)       { return nil, identity.ForbiddenError{} }
func (x PhoneLifecycleContributor) MarshalText() ([]byte, error)     { return x.MarshalJSON() }
func (x UserAnonymizeAuthorization) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (UserAnonymizeAuthorization) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (x UserAnonymizeAuthorization) MarshalText() ([]byte, error) { return x.MarshalJSON() }
