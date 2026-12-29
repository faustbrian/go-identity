package postgres

import "slices"

// EmailDeliveryMetadataBinding names how a retained email delivery intent is
// bound to the user whose email history is exported.
type EmailDeliveryMetadataBinding uint8

const (
	// EmailDeliveryMetadataDirect intents name the user as their subject.
	EmailDeliveryMetadataDirect EmailDeliveryMetadataBinding = iota + 1
	// EmailDeliveryMetadataSignupBirth intents belong to the anonymous signup
	// command whose registration binding names the user.
	EmailDeliveryMetadataSignupBirth
	// EmailDeliveryMetadataGenericEnqueue intents come from the generic
	// delivery enqueue for the user, whatever caller-defined purpose they
	// carry. Only those sent by email are exported.
	EmailDeliveryMetadataGenericEnqueue
	// EmailDeliveryMetadataOriginCapability intents belong to a pre-auth
	// request whose own command issued a one-use capability of
	// CapabilityPurpose to the user (a password reset or magic link).
	EmailDeliveryMetadataOriginCapability
)

// EmailDeliveryMetadataPurpose is one exported email intent purpose, the
// original command purposes that may produce it and its user binding. An
// empty Purpose admits any caller-defined purpose of those commands.
type EmailDeliveryMetadataPurpose struct {
	Purpose         string
	CommandPurposes []string
	Binding         EmailDeliveryMetadataBinding
	// CapabilityPurpose names the one-use capability an origin-bound intent's
	// command issued to the user; empty for every other binding.
	CapabilityPurpose string
}

var emailDeliveryMetadataPurposes = []EmailDeliveryMetadataPurpose{
	{Purpose: "identity.email.verification-request", CommandPurposes: []string{"identity.email.verification-send", "identity.email.change-request"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.email.change-notification", CommandPurposes: []string{"identity.email.change-confirm"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.email.current-address-confirmation", CommandPurposes: []string{"identity.email.change-request"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.admin.mfa-recovery-issue", CommandPurposes: []string{"identity.admin.mfa-recovery-issue"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.email.verification-request", CommandPurposes: []string{"identity.password.signup", "identity.username.signup"}, Binding: EmailDeliveryMetadataSignupBirth},
	{CommandPurposes: []string{"identity.delivery.enqueue"}, Binding: EmailDeliveryMetadataGenericEnqueue},
	{Purpose: "identity.password.reset-request", CommandPurposes: []string{"identity.password.reset-request"}, Binding: EmailDeliveryMetadataOriginCapability, CapabilityPurpose: "identity.password.reset-complete"},
	{Purpose: "identity.magic-link.request", CommandPurposes: []string{"identity.magic-link.request"}, Binding: EmailDeliveryMetadataOriginCapability, CapabilityPurpose: "identity.magic-link.consume"},
}

// emailDeliveryMetadataExported reports whether the closed table admits an
// intent purpose produced by command purpose.
func emailDeliveryMetadataExported(purpose, command string) bool {
	if !queryScopeText(purpose) {
		return false
	}
	for _, p := range emailDeliveryMetadataPurposes {
		if (p.Purpose == "" || p.Purpose == purpose) && slices.Contains(p.CommandPurposes, command) {
			return true
		}
	}
	return false
}

// EmailDeliveryMetadataPurposes returns the closed set of email intent
// purposes the email history export selects, as an independent copy. The
// export's selection SQL and the native delivery validator both follow it;
// any other purpose is outside the export.
func EmailDeliveryMetadataPurposes() []EmailDeliveryMetadataPurpose {
	out := make([]EmailDeliveryMetadataPurpose, len(emailDeliveryMetadataPurposes))
	for i, p := range emailDeliveryMetadataPurposes {
		out[i] = p
		out[i].CommandPurposes = slices.Clone(p.CommandPurposes)
	}
	return out
}

// emailDeliveryMetadataOriginCapability names the capability purpose an
// origin-bound intent of command purpose must have been issued through, or
// "" when the command is not origin-bound.
func emailDeliveryMetadataOriginCapability(command string) string {
	for _, p := range emailDeliveryMetadataPurposes {
		if p.Binding == EmailDeliveryMetadataOriginCapability && slices.Contains(p.CommandPurposes, command) {
			return p.CapabilityPurpose
		}
	}
	return ""
}
