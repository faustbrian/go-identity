package organizationhttp

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

// RecipientInvitationDetailReader owns one current recipient metadata read.
// The native GetMine owner authenticates the original bearer and rechecks the
// current verified recipient independently of organization membership. Calls
// must honor ctx and support concurrent independent requests.
type RecipientInvitationDetailReader interface {
	GetMine(context.Context, organization.InvitationGetMineRequest) (organization.Invitation, error)
}
