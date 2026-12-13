package identity

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstSetInternalCommand() Command {
	return Command{feature: &featureCommandState{
		spec:             FeatureCommandSpec{Operation: FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: FeatureSubjectUser, RecordRequirement: FeatureRecordRequired}},
		passwordFirstSet: func() passwordFirstSetCommandState { return passwordFirstSetCommandState{} },
	}}
}

func TestPasswordFirstSetMixedVariantsDeny(t *testing.T) {
	for name, mix := range map[string]func(*Command){
		"create":             func(c *Command) { c.create = &CreateUserCommand{} },
		"update":             func(c *Command) { c.update = &UpdateUserCommand{} },
		"profile":            func(c *Command) { c.profile = &ProfileUpdateCommand{} },
		"status":             func(c *Command) { c.status = &UserStatusCommand{} },
		"unlink":             func(c *Command) { c.unlink = &AccountUnlinkCommand{} },
		"link":               func(c *Command) { c.link = &AccountLinkCommand{} },
		"account-counters":   func(c *Command) { c.accountCounters = &AccountLinkCounterContext{} },
		"link-preparation":   func(c *Command) { c.linkPreparation = &accountLinkPreparationState{} },
		"unlink-preparation": func(c *Command) { c.unlinkPreparation = &accountUnlinkPreparationState{} },
		"identifier":         func(c *Command) { c.identifier = &IdentifierCommand{} },
		"identifier-proof":   func(c *Command) { c.identifierProof = &capability.Proof{} },
		"privacy":            func(c *Command) { c.privacy = &PrivacyExportRequestCommand{} },
		"privacy-proof":      func(c *Command) { c.privacyProof = &capability.Proof{} },
		"directory-import":   func(c *Command) { c.directoryUserImport = &DirectoryUserImportCommand{} },
		"global-authority":   func(c *Command) { c.globalAuthorityAdvance = &GlobalAuthorityAdvanceCommandSpec{} },
		"anonymize":          func(c *Command) { c.userAnonymize = &UserAnonymizeCommandSpec{} },
		"code":               func(c *Command) { c.feature.code = &authproof.OneTimeCode{} },
		"recovery":           func(c *Command) { c.feature.recovery = &authproof.RecoveryCode{} },
		"cookie":             func(c *Command) { c.feature.preAuthCookie = &auth.BearerCredential{} },
		"session":            func(c *Command) { c.feature.sessionToken = &auth.BearerCredential{} },
		"hash":               func(c *Command) { c.feature.passwordHash = func() string { return "synthetic" } },
		"change": func(c *Command) {
			c.feature.passwordChange = func() (string, auth.BearerCredential, authproof.ReauthenticationProof) {
				return "", auth.BearerCredential{}, authproof.ReauthenticationProof{}
			}
		},
		"reset": func(c *Command) {
			c.feature.passwordReset = func() (string, capability.Proof) { return "", capability.Proof{} }
		},
		"reset-input": func(c *Command) {
			c.feature.passwordResetInput = func() (primitive.Secret, capability.Proof) { return primitive.Secret{}, capability.Proof{} }
		},
		"signin": func(c *Command) {
			c.feature.passwordSignin = func() (primitive.Secret, auth.BearerCredential) { return primitive.Secret{}, auth.BearerCredential{} }
		},
		"signup": func(c *Command) {
			c.feature.passwordSignup = func() (string, auth.BearerCredential) { return "", auth.BearerCredential{} }
		},
		"signup-input": func(c *Command) {
			c.feature.passwordSignupInput = func() (primitive.Secret, auth.BearerCredential) { return primitive.Secret{}, auth.BearerCredential{} }
		},
		"phone-reset": func(c *Command) {
			c.feature.phonePasswordReset = func() phonePasswordResetCommandState { return phonePasswordResetCommandState{} }
		},
		"saml-confirmation": func(c *Command) {
			c.feature.samlIDPConfirmation = func() samlIDPConfirmationCommandState { return samlIDPConfirmationCommandState{} }
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := firstSetInternalCommand()
			if _, ok := c.PasswordFirstSetFeature(); !ok {
				t.Fatal("first-set fixture invalid")
			}
			mix(&c)
			if _, ok := c.PasswordFirstSetFeature(); ok {
				t.Fatal("mixed metadata admitted")
			}
			h, v, b, ok := c.PasswordFirstSetCustody()
			if _, e := v.CommandDigest([32]byte{1}, "identity.command.validation"); ok || h.String() != "" || b.Token() != "" || e == nil {
				t.Fatal("mixed custody admitted")
			}
			if _, ok := c.Feature(); ok {
				t.Fatal("mixed first-set selected legacy feature")
			}
		})
	}
}

func TestPasswordFirstSetRejectsOtherJointCustodySelectors(t *testing.T) {
	c := firstSetInternalCommand()
	c.feature.phonePasswordReset = func() phonePasswordResetCommandState { return phonePasswordResetCommandState{} }
	c.feature.spec.Operation = FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.password-reset-complete", SchemaID: "identity.phone.password-reset-complete.native-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
	if _, ok := c.PhonePasswordResetFeature(); ok {
		t.Fatal("first-set selected phone reset")
	}
	c.feature.phonePasswordReset = nil
	c.feature.samlIDPConfirmation = func() samlIDPConfirmationCommandState { return samlIDPConfirmationCommandState{} }
	c.feature.spec.Operation = FeatureOperation{Owner: "sso/saml", OperationID: "identity.sso.saml-idp-init", SchemaID: "sso-enterprise-saml-idp-init-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectUser}
	if c.isSAMLIDPConfirmation() {
		t.Fatal("first-set selected SAML confirmation")
	}
}
