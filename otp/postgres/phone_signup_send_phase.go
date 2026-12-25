package postgres

import (
	"context"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const phoneSignupNeutralOutput = "identity-otp-phone-signup-neutral-v1\x00"

func phoneSignupOriginalCommand(command identity.Command) bool {
	s, ok := command.Feature()
	return ok && s.Operation == phoneSignupSendOperation() && len(s.Fields) == 2 &&
		s.Fields[0].Name == "otp.send-configuration" && s.Fields[1].Name == "otp.send-request"
}

func (p *authenticationSendContributor) phoneSignupOriginal(ctx context.Context, command identity.Command) (identity.Command, sendRequestRecord, nativeFlow, error) {
	if p == nil || p.store == nil || p.store.phoneSignup == nil {
		return identity.Command{}, sendRequestRecord{}, nativeFlow{}, ErrInvalidCommand
	}
	base := command
	var err error
	if !phoneSignupOriginalCommand(command) {
		base, err = p.store.originalFromGenerated(ctx, command)
		if err != nil {
			return identity.Command{}, sendRequestRecord{}, nativeFlow{}, err
		}
	}
	r, flow, err := p.store.originalPreparedSend(ctx, base)
	return base, r, flow, err
}

func (p *authenticationSendContributor) validatePhoneSignupNeutral(command identity.Command, plan kernel.CommandPlan) error {
	ctx, stop := context.WithTimeout(context.Background(), p.store.codec.maximumDuration)
	defer stop()
	if _, _, _, err := p.phoneSignupOriginal(ctx, command); err != nil {
		return err
	}
	expected, err := p.store.preparedSendPlan(command, nil)
	plan.Digest = [32]byte{}
	if err != nil || !reflect.DeepEqual(plan, expected) || plan.Delivery != nil {
		return ErrInvalidCommand
	}
	return nil
}

func (p *authenticationSendContributor) admitPhoneSignupPreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.phoneSignup == nil {
		return ErrInvalidCommand
	}
	base, _, err := p.original(ctx, command)
	if err != nil {
		return err
	}
	r, flow, err := p.store.originalPreparedSend(ctx, base)
	if err != nil {
		return err
	}
	spec, _ := base.Feature()
	intent, err := p.store.phoneSignupNumberIntent(ctx, command, r)
	if err != nil {
		return err
	}
	if err := p.store.admitSendPrimary(ctx, w, r, flow, spec.Binding, p, command); err != nil {
		return err
	}
	available, err := w.AdmitPhoneSignupNumber(ctx, p, command, intent, p.store.phoneSignup.domain)
	if err != nil {
		return err
	}
	// The tenant/retirement fence can wait. Its result cannot renew the exact
	// original pre-auth or OTP deadline before generation is acknowledged.
	if err := p.store.admitSendPrimary(ctx, w, r, flow, spec.Binding, p, command); err != nil {
		return err
	}
	p.phoneSignup.observed, p.phoneSignup.available = true, available
	return nil
}

func (p *authenticationSendContributor) applyPhoneSignupSend(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	base, r, flow, err := p.phoneSignupOriginal(ctx, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer clear(wire)
	a, inner, err := p.retained(ctx, base, generation, wire)
	defer clear(inner)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := a.Check(ctx); err != nil {
		return identity.FeatureReceipt{}, err
	}
	var phase *issuanceContributor
	var restored identity.Command
	if a.phoneSignupNeutral {
		if !phoneSignupOriginalCommand(command) {
			return identity.FeatureReceipt{}, ErrInvalidCommand
		}
	} else {
		phase, restored, err = p.store.restorePreparedSend(ctx, base, generation, inner)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		actual, _ := command.Feature()
		expected, _ := restored.Feature()
		if !reflect.DeepEqual(actual, expected) {
			return identity.FeatureReceipt{}, ErrInvalidCommand
		}
	}
	spec, _ := command.Feature()
	intent, err := p.store.phoneSignupNumberIntent(ctx, command, r)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	recheck := func() error {
		return p.store.admitSendPrimary(ctx, w, r, flow, spec.Binding, p, command)
	}
	if err := recheck(); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// Exactly one Apply selection records the kernel-owned branch. Final Check
	// repeats it after all effects; a changed selection poisons the transaction.
	available, err := w.SelectPhoneSignupNumber(ctx, p, command, intent, p.store.phoneSignup.domain)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := recheck(); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if a.phoneSignupNeutral && available {
		// A retained no-send never upgrades into a later message. There is no
		// original challenge to issue, and absence is not neutral admission.
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if !available {
		if err := p.store.issueDecoyChallenge(ctx, w, r.continuation, r.policy, r.expiresAt, spec.Binding, recheck); err != nil {
			return identity.FeatureReceipt{}, err
		}
		if err := a.Check(ctx); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}, nil
	}
	return phase.applyIssuance(ctx, w, restored, p)
}

func (p *authenticationSendContributor) checkPhoneSignupCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	_, r, flow, err := p.phoneSignupOriginal(ctx, command)
	if err != nil {
		return err
	}
	spec, _ := command.Feature()
	intent, err := p.store.phoneSignupNumberIntent(ctx, command, r)
	if err != nil {
		return err
	}
	if err := p.store.admitSendPrimary(ctx, w, r, flow, spec.Binding, p, command); err != nil {
		return err
	}
	if _, err := w.SelectPhoneSignupNumber(ctx, p, command, intent, p.store.phoneSignup.domain); err != nil {
		return err
	}
	return p.store.admitSendPrimary(ctx, w, r, flow, spec.Binding, p, command)
}
