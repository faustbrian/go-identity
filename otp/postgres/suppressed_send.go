package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"reflect"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// This record-free native variant conserves the original suppression decision.
// It is never an issuance command, even if a recipient appears during replay.
// The same canonical public route and sole coordinator own its terminal outcome.
func suppressedSendOperation(subject identity.FeatureSubjectRequirement) identity.FeatureOperation {
	op := issuanceOperation(subject)
	op.SchemaID += "-suppressed"
	op.RecordRequirement = identity.FeatureRecordOmitted
	return op
}

func isSuppressedSend(command identity.Command) bool {
	s, ok := command.Feature()
	return ok && s.Operation == suppressedSendOperation(s.Operation.SubjectRequirement)
}

func (p *authenticationSendContributor) mapSuppressedSend(ctx context.Context, input sendInitiationCustody, bearer auth.BearerCredential) (identity.Command, error) {
	if !input.suppressed || input.request.recipient != nil || input.original != (identity.Command{}) {
		return identity.Command{}, ErrInvalidCommand
	}
	original, err := p.store.mapPreparedSendRequest(ctx, input.request, input.binding, bearer)
	if err != nil {
		return identity.Command{}, err
	}
	wire, err := p.initiationReference(input)
	if err != nil {
		return identity.Command{}, err
	}
	defer clear(wire)
	spec, _ := original.Feature()
	spec.Operation = suppressedSendOperation(spec.Operation.SubjectRequirement)
	spec.Binding.RecordID = ""
	spec.Binding.SchemaID = spec.Operation.SchemaID
	spec.Fields = []identity.FeatureField{{Name: "otp.send-risk-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}}}
	return sendCommandWithBearer(spec, original)
}

func (p *authenticationSendContributor) suppressedInput(ctx context.Context, command identity.Command) (sendInitiationCustody, identity.Command, error) {
	bad := func(err error) (sendInitiationCustody, identity.Command, error) {
		return sendInitiationCustody{}, identity.Command{}, err
	}
	if ctx == nil || p == nil || p.store == nil || !isSuppressedSend(command) {
		return bad(ErrInvalidCommand)
	}
	spec, _ := command.Feature()
	if len(spec.Fields) != 1 || spec.Fields[0].Name != "otp.send-risk-input" || spec.Fields[0].Value.Kind != identity.FeatureBytes {
		return bad(ErrInvalidCommand)
	}
	input, err := p.restoreInitiationReference(ctx, command, spec.Fields[0].Value.Bytes)
	if err != nil {
		return bad(err)
	}
	if !input.suppressed || input.request.recipient != nil || input.original != (identity.Command{}) {
		return bad(ErrInvalidCommand)
	}
	expected := input.binding
	expected.RecordID, expected.SchemaID = "", spec.Operation.SchemaID
	if spec.Binding != expected {
		return bad(ErrInvalidCommand)
	}
	bearer, ok := command.SessionToken()
	if !ok {
		bearer, ok = command.PreAuthCookie()
	}
	if !ok {
		return bad(ErrInvalidCommand)
	}
	original, err := p.store.mapPreparedSendRequest(ctx, input.request, input.binding, bearer)
	if err != nil {
		return bad(err)
	}
	return input, original, nil
}

func suppressedSendAAD(command identity.Command, generation uint64) (envelope.Context, error) {
	spec, ok := command.Feature()
	if !ok || !isSuppressedSend(command) || generation == 0 || len(spec.Fields) != 1 || spec.Fields[0].Name != "otp.send-risk-input" || spec.Fields[0].Value.Kind != identity.FeatureBytes || len(spec.Fields[0].Value.Bytes) < 1 || len(spec.Fields[0].Value.Bytes) > 8192 {
		return envelope.Context{}, ErrInvalidCommand
	}
	wire := appendInitiationBinding([]byte("identity-otp-suppressed-output-v1\x00"), spec.Binding)
	wire = binary.BigEndian.AppendUint64(wire, generation)
	wire = append(wire, spec.Fields[0].Value.Bytes...)
	digest := sha256.Sum256(wire)
	clear(wire)
	return envelope.NewContext(map[string]string{"profile": "identity-otp-suppressed-output-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *authenticationSendContributor) suppressedSendPlan(command identity.Command) (kernel.CommandPlan, error) {
	return p.store.sendPlan(command, nil, true)
}

func (p *authenticationSendContributor) validateSuppressedSend(ctx context.Context, command identity.Command, plan kernel.CommandPlan) error {
	if _, _, err := p.suppressedInput(ctx, command); err != nil {
		return err
	}
	expected, err := p.suppressedSendPlan(command)
	plan.Digest = [32]byte{}
	if err != nil || !reflect.DeepEqual(plan, expected) {
		return ErrInvalidCommand
	}
	return nil
}

func (p *authenticationSendContributor) admitSuppressedSend(ctx context.Context, w kernel.Work, command identity.Command) error {
	_, original, err := p.suppressedInput(ctx, command)
	if err != nil {
		return err
	}
	r, flow, err := p.store.originalPreparedSend(ctx, original)
	if err != nil {
		return err
	}
	spec, _ := command.Feature()
	binding, registration, _, err := w.FeatureScope(p)
	if err != nil || binding != spec.Binding || registration.Operation != spec.Operation {
		return ErrInvalidCommand
	}
	return p.store.admitSendPrimary(ctx, w, r, flow, binding, p, command)
}

func (p *authenticationSendContributor) applySuppressedSend(ctx context.Context, w kernel.Work, command, invoked identity.Command, captcha []identity.FeatureField) (identity.FeatureReceipt, error) {
	wire, generation, err := w.FeaturePreparationOutput(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer clear(wire)
	a, inner, err := p.retained(ctx, command, generation, wire)
	defer clear(inner)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	input, _, err := p.suppressedInput(ctx, command)
	if err != nil || a.dimensions != input.risk || !bytes.Equal(inner, []byte("IOAS1")) || p.requireSendCaptcha(a, captcha) != nil {
		return identity.FeatureReceipt{}, ErrInvalidCommand
	}
	if err := a.Check(ctx); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.admitSuppressedSend(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	// A suppressed send is limited exactly as a real one and keeps a
	// never-delivered decoy challenge written through the real issuance
	// writer, so neither the limit nor a later signin reveals the recipient.
	spec, _ := command.Feature()
	if err := p.store.issueDecoy(ctx, w, input.request, spec.Binding, func() error {
		return p.admitSuppressedSend(ctx, w, command)
	}); err != nil {
		return identity.FeatureReceipt{}, denySendLimited(ctx, w, p, invoked, err)
	}
	if err := a.Check(ctx); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: spec.Operation}, nil
}
