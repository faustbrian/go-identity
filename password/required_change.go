package password

import (
	"context"
	"fmt"
	"log/slog"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

// RequiredPasswordChangeRequest borrows the new password, original restricted
// capability and original preauth browser cookie. Caller, Origin and Network
// are trusted transport provenance, never a body-selected target or generation.
// Destroy Password after return. Native execution repeats current admission.
type RequiredPasswordChangeRequest struct {
	TenantID        identity.TenantID
	Password        primitive.Secret
	Proof           capability.Proof
	Cookie          bearer.BearerCredential
	Caller          authorization.DecisionContext
	Origin, Network string
}

// RequiredPasswordChangeService is the selected original change-only workflow,
// not self-change, reset or MFA. It requires an explicit original key and owns
// atomic capability/browser/generation validation, screening, password mutation
// and marker clearing. Matching retries return only the original receipt.
// Implementations honor bounded contexts and concurrent independently owned
// inputs. No ordinary session, proof or cookie is issued by completion.
type RequiredPasswordChangeService interface {
	CompleteRequiredPasswordChange(context.Context, RequiredPasswordChangeRequest, identity.IdempotencyKey) (ChangeResult, error)
}

func (RequiredPasswordChangeRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("password.RequiredPasswordChangeRequest(redacted)"))
}
func (RequiredPasswordChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (RequiredPasswordChangeRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (RequiredPasswordChangeRequest) LogValue() slog.Value {
	return slog.StringValue("password.RequiredPasswordChangeRequest(redacted)")
}
