package reference

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// AdminUserAnonymizeKeyRequest is the target and original intent for a keyed
// anonymization. Password is borrowed for a new attempt only; the caller owns
// its destruction. A committed retry needs neither a password nor a proof.
// Supply Network and Device from trusted request facts, not user-selected
// identifiers. Retention and legal hold remain native owner decisions.
type AdminUserAnonymizeKeyRequest struct {
	IdempotencyKey identity.IdempotencyKey
	TenantID       identity.TenantID
	TargetID       identity.UserID
	Reason         identity.PolicyReason
	Password       primitive.Secret
	Network        string
	Device         string
}

// Format withholds all request credentials and administrative intent.
func (AdminUserAnonymizeKeyRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.AdminUserAnonymizeKeyRequest(redacted)"))
}

// MarshalJSON disables implicit export of the password and request intent.
func (AdminUserAnonymizeKeyRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText disables implicit text and map-key export.
func (AdminUserAnonymizeKeyRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue redacts structured logs.
func (AdminUserAnonymizeKeyRequest) LogValue() slog.Value {
	return slog.StringValue("reference.AdminUserAnonymizeKeyRequest(redacted)")
}

// RequestKeyed authenticates the current password/TOTP administrator and
// resolves an immutable original command. If the native journal has started,
// recover that command without verifying the password or redelivering proof.
// Otherwise it verifies the submitted password and spends its original bound
// proof in the native mutation. No proof is returned. A pending result records
// admission only. On unknown outcome, retry the same key and intent; absence
// is observed at one primary read and never proves historical rollback.
func (s *UserAnonymizationService) RequestKeyed(ctx context.Context, input AdminUserAnonymizeKeyRequest, current AdminUserAnonymizeSession) (identity.CommandResult, error) {
	return s.requestKeyed(ctx, input, current, nil)
}

func (s *UserAnonymizationService) requestKeyed(ctx context.Context, input AdminUserAnonymizeKeyRequest, current AdminUserAnonymizeSession, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	work, done, n, err := s.enter(ctx, input.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	observation, actor, err := authenticateAdminPasswordTOTPCookie(work, n.sessions, n.clock, n.csrf, input.TenantID, current.Cookie, current.CSRF)
	if err != nil {
		return identity.CommandResult{}, err
	}
	factor, err := observation.Session.MFAAuthentication().Bindings()
	if err != nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	deadline := observation.ValidUntil()
	if original := factor.VerifiedAt.Add(adminStatusFreshness); original.Before(deadline) {
		deadline = original
	}
	work, cancel := context.WithTimeout(work, deadline.Sub(n.clock.Now()))
	defer cancel()
	caller := n.caller(identity.CommandBinding{TenantID: input.TenantID, UserID: input.TargetID, ActorID: identity.ActorID(actor)})
	if admit != nil {
		if err := n.authorizeKeyedAnonymizationTransport(work, caller); err != nil {
			return identity.CommandResult{}, err
		}
		if err := checkAdminStatusFreshness(observation, n.clock.Now()); err != nil {
			return identity.CommandResult{}, err
		}
		if err := admit(work, actor); err != nil {
			return identity.CommandResult{}, err
		}
	}
	command, err := n.native.ResolveUserAnonymizeKey(work, kernel.UserAnonymizeKeyRequest{
		IdempotencyKey: input.IdempotencyKey, UserID: input.TargetID, Reason: input.Reason, PolicyID: n.policyID,
	}, caller)
	if err != nil {
		return identity.CommandResult{}, err
	}
	spec, ok := command.UserAnonymize()
	if !ok {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	caller.CorrelationID = spec.Binding.CorrelationID
	prior, started, err := n.keyedAnonymizationHistory(work, spec.Binding, caller, observation)
	if err != nil || started {
		return prior, err
	}
	if err := checkAdminStatusFreshness(observation, n.clock.Now()); err != nil {
		return identity.CommandResult{}, err
	}
	if input.Password.Len() == 0 {
		return identity.CommandResult{}, identity.InvalidInputError{Field: "password"}
	}
	verified, err := n.verifyBoundPassword(work, command, spec.Binding, password.CookieVerificationRequest{
		Request: password.VerificationRequest{Session: current.Cookie, Password: input.Password, Network: input.Network, Device: input.Device}, CSRFToken: current.CSRF,
	})
	if err != nil {
		return n.recoverConcurrentAnonymization(work, spec.Binding, caller, observation, identity.CommandResult{}, err)
	}
	if verified.Outcome != identity.CommitOutcomeCommitted || verified.Proof == (auth.ReauthenticationProof{}) {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	result, err := n.native.Request(work, command, passwordpg.UserAnonymizePrimaryRequest{
		Session: current.Cookie, CSRFToken: current.CSRF, Proof: verified.Proof, Caller: caller,
	})
	if err != nil {
		return n.recoverConcurrentAnonymization(work, spec.Binding, caller, observation, result, err)
	}
	return result, nil
}

func (n *userAnonymizationState) keyedAnonymizationHistory(ctx context.Context, b identity.CommandBinding, caller authorization.DecisionContext, sessionRead session.GetResult) (identity.CommandResult, bool, error) {
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: authorization.SubjectUser, OperationID: b.OperationID}
	history, err := n.coordinator.ObserveCommandAdmission(ctx, query, caller)
	if history.Validate() != nil {
		if err != nil {
			return identity.CommandResult{}, false, err
		}
		return identity.CommandResult{}, false, identity.UnavailableError{}
	}
	if history.Absent {
		return identity.CommandResult{}, false, err
	}
	if history.Record.Binding != b || history.Record.Feature != nil {
		return identity.CommandResult{}, false, identity.ForbiddenError{}
	}
	result, err := n.native.Recover(ctx, b, caller)
	if freshness := checkAdminStatusFreshness(sessionRead, n.clock.Now()); freshness != nil {
		return identity.CommandResult{}, true, freshness
	}
	return result, true, err
}

func (n *userAnonymizationState) recoverConcurrentAnonymization(ctx context.Context, b identity.CommandBinding, caller authorization.DecisionContext, sessionRead session.GetResult, attempt identity.CommandResult, err error) (identity.CommandResult, error) {
	// An authorized parallel retry may have won after the initial absence
	// read. Return only native history that is now visible for the same key.
	if _, conflict := errors.AsType[identity.ConflictError](err); conflict {
		if recovered, started, recoveryErr := n.keyedAnonymizationHistory(ctx, b, caller, sessionRead); started {
			return recovered, recoveryErr
		}
	} else if _, denied := errors.AsType[identity.ForbiddenError](err); denied {
		if recovered, started, recoveryErr := n.keyedAnonymizationHistory(ctx, b, caller, sessionRead); started {
			return recovered, recoveryErr
		}
	}
	return attempt, err
}
