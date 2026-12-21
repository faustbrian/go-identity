package sessionhttp

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// CanonicalSelfRevokeAdmission is the selected operation's one-use subject
// admission callback. After original primary caller, stored CSRF, target/version
// and policy checks, the owner invokes it synchronously with the derived user
// and an equally or more tightly bounded context. It debits the existing secret
// subject budget, then allocates one original event identity. Errors return no
// identity and forbid execution. The callback is borrowed only for this call;
// it is not native session authority and must not be retained or retried.
type CanonicalSelfRevokeAdmission func(context.Context, identity.UserID) (identity.LifecycleEventID, error)

// CanonicalSelfRevokeOwner explicitly selects native canonical publication for
// the unchanged ordinary-cookie input. It must preserve every original caller,
// CSRF, target, policy and deadline check of SelfRevokeOwner. Successful admission
// supplies the original event ID for NewCanonicalRevokeOneCommand and selected
// opaque preparation, never a legacy command conversion or permission by itself.
// The original command/event must survive execution ambiguity; implementations
// must not retry execution, request another ID or retain the admission callback.
// Dependencies are borrowed, bounded and concurrency-safe.
type CanonicalSelfRevokeOwner interface {
	RevokeCanonicalWithAdmission(context.Context, SelfRevokeInput, CanonicalSelfRevokeAdmission) (SelfRevokeResult, error)
}

// NewCanonicalSelfRevokeOperation opts into the selected original-event owner
// on the existing POST /v1/session/revoke-one wire. c.Native must be absent;
// native is the sole selected owner. All other configuration, strict body,
// cookie/CSRF/Origin, rate, deadline, response and recovery rules are those of
// NewSelfRevokeOperation. Neither event nor command IDs are client inputs.
// Construction performs no IO/callbacks/allocation of event identities. Each
// request calls native once; one event is allocated only after its successful
// original subject admission. This port does not publish or invalidate caches.
func NewCanonicalSelfRevokeOperation(c SelfRevokeConfig, native CanonicalSelfRevokeOwner) (identityhttp.OperationDescriptor, error) {
	if c.Native != nil || adminStatusMissing(native) {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	c.Native = canonicalSelfRevokeAdapter{native}
	return NewSelfRevokeOperation(c)
}

type canonicalSelfRevokeAdapter struct{ native CanonicalSelfRevokeOwner }

func (s canonicalSelfRevokeAdapter) RevokeWithAdmission(ctx context.Context, in SelfRevokeInput, admit func(context.Context, identity.UserID) error) (SelfRevokeResult, error) {
	attempted := false
	var admissionErr error
	result, err := s.native.RevokeCanonicalWithAdmission(ctx, in, func(bounded context.Context, user identity.UserID) (identity.LifecycleEventID, error) {
		// Keep the existing handler's admission callback authoritative for
		// repeated calls as well, so an ignored second error cannot hide it.
		admissionErr = admit(bounded, user)
		if attempted || admissionErr != nil {
			if admissionErr == nil {
				admissionErr = identityhttp.ErrUnavailable
			}
			attempted = true
			return "", admissionErr
		}
		attempted = true
		event, allocationErr := identity.NewLifecycleEventID()
		if allocationErr != nil || string(event) == string(in.CommandID) || bounded.Err() != nil {
			admissionErr = session.ErrUnavailable
			return "", admissionErr
		}
		return event, nil
	})
	if admissionErr != nil {
		return result, admissionErr
	}
	return result, err
}
