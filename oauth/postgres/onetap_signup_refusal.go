package postgres

import (
	"bytes"
	"context"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const oneTapSignupRefusalPrefix = "identity-oauth-onetap-signup-refusal-v1\x00"

func (p *oneTapCallbackPhase) sealOneTapSignupRefusal(ctx context.Context, generation uint64) ([]byte, error) {
	if p.service.signup == nil || p.service.start.credentialProfile != oneTapSignedAssertion {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	wire, err := p.service.start.sealOneTap(ctx, aad, signupRefusalOutput{Schema: 1, Generation: generation, Reason: "email-unverified"}, 4096)
	if err != nil {
		return nil, err
	}
	return append([]byte(oneTapSignupRefusalPrefix), wire...), nil
}

func (p *oneTapCallbackPhase) RestoreOneTapSignupPreparationRefusal(ctx context.Context, original identity.Command, generation uint64, wire []byte) (bool, error) {
	if !bytes.HasPrefix(wire, []byte(oneTapSignupRefusalPrefix)) {
		return false, nil
	}
	if ctx == nil || p == nil || p.service == nil || p.service.signup == nil || p.service.start.credentialProfile != oneTapSignedAssertion || original != p.original || len(wire) > 8192 {
		return false, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return false, err
	}
	var output signupRefusalOutput
	if err := p.service.start.openOneTap(ctx, aad, wire[len(oneTapSignupRefusalPrefix):], 4096, &output); err != nil {
		return false, err
	}
	if output.Schema != 1 || output.Generation != generation || output.Reason != "email-unverified" {
		return false, identity.ForbiddenError{}
	}
	return true, nil
}

func (p *oneTapCallbackPhase) CleanupOneTapSignupPreparationRefusal(ctx context.Context, w kernel.Work) error {
	if p == nil || p.service == nil || p.service.signup == nil || p.service.start.credentialProfile != oneTapSignedAssertion {
		return identity.ForbiddenError{}
	}
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || feature != p.registration() || lifecycle != oneTapCallbackLifecycle() {
		return identity.ForbiddenError{}
	}
	start := p.service.start
	if err := start.requirePreAuth(ctx, w, p.browser); err != nil {
		return err
	}
	flow, err := base64.RawURLEncoding.Strict().DecodeString(p.grant.Original.AnonymousFlowID)
	if err != nil || len(flow) != 16 {
		return identity.ForbiddenError{}
	}
	original, err := base64.RawURLEncoding.Strict().DecodeString(string(p.grant.Original.CommandID))
	if err != nil || len(original) != 16 {
		return identity.ForbiddenError{}
	}
	database, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	// The issuance clock stamped issued_at; erase at the judged instant.
	at, err := oneTapGrantEraseInstant(database, p.grant.IssuedAt)
	if err != nil {
		return identity.ForbiddenError{}
	}
	n, err := w.Exec(ctx, oneTapCallbackGrantEraseSQL(start.config().Schema), string(binding.TenantID), flow, original, p.grant.Original.OperationID, p.grant.IssuedAt, p.grant.Grant.ExpiresAt, p.grant.CiphertextDigest[:], at)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

var _ kernel.OneTapSignupPreparationRefusalContributor = (*oneTapCallbackPhase)(nil)
