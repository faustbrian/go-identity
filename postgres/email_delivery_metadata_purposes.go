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
)

// EmailDeliveryMetadataPurpose is one exported email intent purpose, the
// original command purposes that may produce it and its user binding.
type EmailDeliveryMetadataPurpose struct {
	Purpose         string
	CommandPurposes []string
	Binding         EmailDeliveryMetadataBinding
}

var emailDeliveryMetadataPurposes = []EmailDeliveryMetadataPurpose{
	{Purpose: "identity.email.verification-request", CommandPurposes: []string{"identity.email.verification-send", "identity.email.change-request"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.email.change-notification", CommandPurposes: []string{"identity.email.change-confirm"}, Binding: EmailDeliveryMetadataDirect},
	{Purpose: "identity.email.verification-request", CommandPurposes: []string{"identity.password.signup", "identity.username.signup"}, Binding: EmailDeliveryMetadataSignupBirth},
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
