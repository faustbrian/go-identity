package valkey

import (
	"context"
	"strings"

	"github.com/faustbrian/go-identity/risk"
)

// newOwnedRecovery builds an owned recovery around a test transport. Production
// builds it in NewVelocityRecovery from NewVelocityRecoveryAuthorities.
func newOwnedRecovery(layout commandLayout, transport *nativeTransport, issuer risk.VelocityNativeIssuer) (ownedRecovery, error) {
	reader, err := issuer.JournalVerifier()
	if err != nil || transport == nil || !boundedScope(layout.namespace) || len(layout.secret) < 32 {
		return ownedRecovery{}, risk.ErrInvalidPolicy
	}
	verifier, err := issuer.Verifier()
	if err != nil {
		return ownedRecovery{}, err
	}
	return ownedRecovery{layout: layout, transport: transport, issuer: issuer, reader: reader, verifier: verifier}, nil
}

// recoverFence sends the recovery fence script for a plan, as the owned
// recovery's fence does, so tests can drive the script through a transport.
func (t *nativeTransport) recoverFence(ctx context.Context, p commandPlan, previous, current string) error {
	if _, err := commandArguments(p); err != nil {
		return err
	}
	if _, ok := recoveryFenceFields(current, p.epoch); !ok {
		return risk.ErrInvalidCounterCommand
	}
	if previous != "" {
		if len(previous) > 128 {
			return risk.ErrInvalidCounterCommand
		}
		fields := strings.Split(previous, "|")
		if len(fields) != 5 {
			return risk.ErrInvalidCounterCommand
		}
		if _, ok := recoveryFenceFields(previous, fields[1]); !ok {
			return risk.ErrInvalidCounterCommand
		}
	}
	reply, err := t.executeScript(ctx, recoveryFenceScript, p.keys[:1], []string{previous, current})
	return recoveryAcknowledgement(reply, err, "fenced", current)
}
