# Select recipient invitation detail

With the existing native organization invitation owner configured, select the
separate Go-only reader with `features.OrganizationRecipientInvitationDetails()`.
Call `GetMine` with an `organization.InvitationGetMineRequest` containing the
original current bearer authentication, one invitation ID and a correlation ID.

The result is the same safe `organization.Invitation` metadata as the current
recipient's `OrganizationInvitations().ListMine` view. The existing self-list
action on the authenticated user, directory authority and current recipient
session govern both. The selected ID does not authenticate the recipient.

No additional permission, HTTP route, mutation, credential profile, delivery
status, invitation proof or recipient-address disclosure is enabled. Existing
manager `OrganizationInvitations().Get` remains a separate owner-only read.

To additionally select the recipient query view on the existing canonical
invitation-get route, use the separate [HTTP opt-in](organization_recipient_invitation_detail_http.md).
The direct accessor alone does not enable that view.
