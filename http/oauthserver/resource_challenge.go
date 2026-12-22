package oauthserverhttp

import (
	"context"
	"errors"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

// ResourceChallenger writes RFC 6750 Bearer challenges for an application's
// protected routes. It exists only together with the mounted
// protected-resource metadata operation it came from, so every
// resource_metadata pointer it writes names a document this resource serves.
type ResourceChallenger struct{ verifier *oauth.ResourceVerifier }

// NewProtectedResourceMetadataOperationWithChallenges returns the operation of
// NewProtectedResourceMetadataOperation together with the challenger for the
// same verifier. Mount the operation, then use the challenger on the
// resource's own protected routes.
func NewProtectedResourceMetadataOperationWithChallenges(ctx context.Context, c ProtectedResourceMetadataConfig) (identityhttp.OperationDescriptor, *ResourceChallenger, error) {
	op, err := NewProtectedResourceMetadataOperation(ctx, c)
	if err != nil {
		return identityhttp.OperationDescriptor{}, nil, err
	}
	return op, &ResourceChallenger{verifier: c.Verifier}, nil
}

// Write answers a failed protected request. err is
// oauth.ErrMissingResourceToken when the request carried no bearer token, or
// the error Verify returned; demanded is the catalog scope the route asked
// Verify for. A missing or invalid token is 401 and insufficient scope is 403,
// each with the native WWW-Authenticate challenge naming the RFC 9728
// document. Anything without a challenge, including an out-of-catalog demand,
// unavailability and cancellation, is 503 temporarily_unavailable. Responses
// are no-store JSON; a missing token gets an empty object, as RFC 6750 section
// 3.1 omits the error code then. Malformed requests are the route's own 400.
func (c *ResourceChallenger) Write(w http.ResponseWriter, err error, demanded string) {
	if c == nil || w == nil {
		return
	}
	challenge, ok := c.verifier.ResourceChallenge(err, demanded)
	if !ok {
		transport.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable"})
		return
	}
	w.Header().Set("WWW-Authenticate", challenge.WWWAuthenticate)
	body := map[string]string{}
	switch {
	case errors.Is(err, oauth.ErrInvalidResourceToken):
		body["error"] = "invalid_token"
	case errors.Is(err, oauth.ErrInvalidScope):
		body["error"] = "insufficient_scope"
	}
	transport.WriteJSON(w, challenge.Status, body)
}
