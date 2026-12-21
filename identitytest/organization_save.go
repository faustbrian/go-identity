package identitytest

import (
	"context"
	"net/http"
	"testing"
)

// IdentitytestOrganizationSave saves explicit disposable organization metadata
// through IdentitytestOrganizationUpdate. This is the organization-save fixture
// operation, not a store-level upsert: the organization must already exist and
// the caller supplies its exact current ID/version, replacement name/slug and
// original request key in req. It never creates a missing organization, reads
// or advances a version, constructs authority or retries a submission.
//
// The existing update helper remains the sole request owner, including its
// test-only restriction, verified loopback TLS, original bearer, deadline and
// cleanup. The returned native response is unread and unchanged, including
// denials and conflicts. A nil error reports transport completion, not a
// committed save. The caller must interpret the native outcome, promptly close
// the body and never log its credential-bearing Request. Server-side cleanup
// remains with the caller's existing disposable fixture lifecycle.
func IdentitytestOrganizationSave(owner testing.TB, ctx context.Context, req OrganizationUpdateRequest) (*http.Response, error) {
	return IdentitytestOrganizationUpdate(owner, ctx, req)
}
