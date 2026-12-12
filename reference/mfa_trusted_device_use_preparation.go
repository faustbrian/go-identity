package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type trustedDeviceUseAdmission struct{ phase *trustedDeviceUsePhase }
type trustedDeviceUseOutput struct {
	Version   uint8
	Fields    []identity.FeatureField
	Admission magicTOTPStoredAdmission
}

func (p *trustedDeviceUsePhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || command != p.mapped {
		return invalidTrustedDeviceUse()
	}
	return p.ValidateFeatureCommand(command, plan)
}

func (p *trustedDeviceUsePhase) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if p == nil || command != p.mapped {
		return nil, invalidTrustedDeviceUse()
	}
	if err := p.browser(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	f, _ := command.Feature()
	b := f.Binding
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	result, err := p.state.base.config.Risk.Evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	p.admission, err = p.state.custody.Prepare(ctx, result, scope)
	if err != nil {
		return nil, err
	}
	a := &trustedDeviceUseAdmission{phase: p}
	return a, a.Check(ctx)
}

func (a *trustedDeviceUseAdmission) Check(ctx context.Context) error {
	if a == nil || a.phase == nil {
		return invalidTrustedDeviceUse()
	}
	now := time.Now().UTC()
	if err := a.phase.browser(ctx, now); err != nil {
		return err
	}
	return a.phase.admission.CheckAt(ctx, now)
}

func (*trustedDeviceUsePhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidTrustedDeviceUse()
}

func (p *trustedDeviceUsePhase) sessionAuthority(id, family string) (session.AuthoritySnapshot, error) {
	a, err := p.input.passwordPrimary.Authority.Bindings()
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	keys, err := sessionpg.SessionAuthorityKeys(p.request.TenantID, p.input.userID(), family, id)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	factor, err := mfapg.FactorAuthorityKey(p.request.TenantID, p.input.userID())
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	a.SessionFamily = session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}
	a.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factor, Version: p.input.scope.FactorVersion}}
	return session.NewAuthoritySnapshot(a)
}

func (a *trustedDeviceUseAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	p := a.phase
	if generation == 0 || p.prepared != (session.PreparedIssuance{}) {
		return nil, invalidTrustedDeviceUse()
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	family, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	authority, err := p.sessionAuthority(string(id), string(family))
	if err != nil {
		return nil, err
	}
	c := p.input.scope
	remember, err := c.RememberPolicy.Bindings()
	if err != nil {
		return nil, err
	}
	completion, err := p.completion()
	if err != nil {
		return nil, err
	}
	f, _ := p.mapped.Feature()
	now := time.Now().UTC().Truncate(time.Microsecond)
	until := c.ExpiresAt
	if p.metadata.Device.ExpiresAt.Before(until) {
		until = p.metadata.Device.ExpiresAt
	}
	d, err := session.NewTrustedDeviceAuthentication(session.TrustedDeviceAuthenticationSpec{
		TenantID: c.TenantID, UserID: p.input.userID(), CommandID: f.Binding.CommandID,
		PrimaryCommandID: p.input.passwordPrimary.CommandID, ContinuationID: identity.CommandID(c.ID),
		ContinuationScopeDigest: completion.ScopeDigest, ContinuationVersion: c.Version,
		DeviceID: identity.CommandID(p.metadata.Device.ID), DeviceOriginCommandID: p.metadata.OriginCommandID, DeviceVersion: p.metadata.Device.Version,
		FactorID: p.metadata.FactorID, EnrollmentVersion: p.metadata.EnrollmentVersion, FactorAuthorityVersion: c.FactorVersion,
		Remember: remember, CheckedAt: now, ValidUntil: until,
	})
	if err != nil {
		return nil, err
	}
	metadata := p.input.passwordPrimary.Authentication
	metadata.Kind = session.AuthenticationTrustedDevice
	spec := session.SessionSpec{
		SessionID: string(id), FamilyID: string(family), TenantID: c.TenantID, UserID: p.input.userID(), Audience: c.Audience,
		Version: 1, FamilyVersion: 1, Remember: c.RememberPolicy, Authority: authority,
		Authentication: metadata, IssuedAt: now, LastActivityAt: now,
	}
	p.prepared, err = p.issuer.PrepareTrustedDevice(f.Binding, spec, d)
	if err != nil {
		return nil, err
	}
	record, ok := p.prepared.Session()
	if !ok {
		return nil, invalidTrustedDeviceUse()
	}
	fields, err := sessionpg.TrustedDeviceCompletionSessionFields(record)
	if err != nil {
		return nil, err
	}
	successor, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	token, err := session.NewToken(32)
	if err != nil {
		return nil, err
	}
	p.native = mfapg.TrustedDeviceCompletionInput{Device: p.metadata.Device, LookupKeyVersion: p.metadata.LookupKeyVersion, Token: p.request.DeviceToken, Risk: p.admission, SuccessorID: mfa.TrustedDeviceID(successor), SuccessorToken: token}
	deviceFields, err := p.state.devices.Fields(f.Binding, p.native)
	if err != nil {
		return nil, err
	}
	fields = append(fields, deviceFields...)
	plain, err := json.Marshal(trustedDeviceUseOutput{Version: 1, Fields: fields, Admission: magicTOTPStoredAdmission(p.admission.Prepared())})
	defer clear(plain)
	if err != nil || len(plain) > 57344 {
		return nil, invalidTrustedDeviceUse()
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	sealed, err := p.state.base.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.state.base.config.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, err
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) == 0 || len(wire) > 65536 {
		clear(wire)
		return nil, invalidTrustedDeviceUse()
	}
	return wire, nil
}

func (p *trustedDeviceUsePhase) outputAAD(generation uint64) (envelope.Context, error) {
	if p == nil || p.input == nil || generation == 0 {
		return envelope.Context{}, invalidTrustedDeviceUse()
	}
	f, _ := p.input.command.Feature()
	frame, err := json.Marshal(struct {
		Feature    identity.FeatureCommandSpec
		Generation uint64
		Profile    string
	}{f, generation, p.state.config.ConfigurationID})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, err
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-mfa-trusted-device-session-output-v1", "binding": hex.EncodeToString(digest[:])})
}

func (p *trustedDeviceUsePhase) RestoreFeaturePreparation(ctx context.Context, original identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	deny := func() (identity.Command, kernel.CommandPlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, invalidTrustedDeviceUse()
	}
	if p == nil || p.input == nil || original != p.mapped || len(wire) == 0 || len(wire) > 65536 {
		return deny()
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return deny()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return deny()
	}
	plain, err := p.state.base.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > 57344 {
		return deny()
	}
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	var output trustedDeviceUseOutput
	if decoder.Decode(&output) != nil || decoder.Decode(new(any)) != io.EOF || output.Version != 1 || len(output.Fields) == 0 || len(output.Fields) > 128 {
		return deny()
	}
	canonical, err := json.Marshal(output)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plain, canonical) {
		return deny()
	}
	for _, field := range output.Fields {
		if !strings.HasPrefix(field.Name, "session.") && !strings.HasPrefix(field.Name, "device.") {
			return deny()
		}
	}
	f, _ := original.Feature()
	f.Fields = append(f.Fields, output.Fields...)
	command, err := identity.NewFeaturePreAuthCommand(f, p.request.Cookie)
	if err != nil {
		return deny()
	}
	record, err := sessionpg.TrustedDeviceCompletionSession(command)
	if err != nil {
		return deny()
	}
	s, err := record.Bindings()
	if err != nil || s.UserID != p.input.userID() || s.TenantID != p.request.TenantID {
		return deny()
	}
	expected, err := p.sessionAuthority(s.SessionID, s.FamilyID)
	actual, ae := s.Authority.Bindings()
	want, we := expected.Bindings()
	if err != nil || ae != nil || we != nil || actual != want {
		return deny()
	}
	scope := risk.Context{Tenant: string(f.Binding.TenantID), Operation: risk.Action(f.Binding.OperationID), Attempt: string(f.Binding.CommandID)}
	admission, err := p.state.custody.Restore(ctx, risk.PreparedProtectedProviderAdmission(output.Admission), scope)
	if err != nil {
		return deny()
	}
	if p.prepared != (session.PreparedIssuance{}) {
		owned, ok := p.prepared.Session()
		ownedFields, oe := sessionpg.TrustedDeviceCompletionSessionFields(owned)
		storedFields, se := sessionpg.TrustedDeviceCompletionSessionFields(record)
		if !ok || oe != nil || se != nil || !reflect.DeepEqual(ownedFields, storedFields) {
			return deny()
		}
		nativeFields, err := p.state.devices.Fields(f.Binding, p.native)
		if err != nil {
			return deny()
		}
		for _, field := range nativeFields {
			found := false
			for _, stored := range output.Fields {
				if reflect.DeepEqual(field, stored) {
					found = true
					break
				}
			}
			if !found {
				return deny()
			}
		}
	} else {
		p.native, err = p.state.devices.RestoreInput(command, p.metadata.Device, p.metadata.LookupKeyVersion, p.request.DeviceToken, admission)
		if err != nil {
			return deny()
		}
	}
	p.command, p.admission = command, admission
	plan, err := p.declaration()
	return command, plan, err
}

func (p *trustedDeviceUsePhase) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, command, generation, wire); err != nil {
		return nil, err
	}
	a := &trustedDeviceUseAdmission{phase: p}
	return a, a.Check(ctx)
}

var _ kernel.FeatureAdmissionPreparationContributor = (*trustedDeviceUsePhase)(nil)
