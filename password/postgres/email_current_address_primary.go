package passwordpostgres

import (
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Select only the two closed password-origin current-address schemas. This
// constructs command metadata, not proof possession or mutation permission;
// the registered email owner and original Work still fence those separately.
func emailPrimaryBoundOperation(source *EmailPrimarySource, binding identity.CommandBinding) identity.FeatureOperation {
	if !source.action && source.factor == nil && source.config.Action == "identity.email.change-request" {
		for _, op := range []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()} {
			if binding.SchemaID == op.SchemaID {
				return op
			}
		}
	}
	return source.operation()
}
