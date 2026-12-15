package postgres

import (
	"bytes"
	"encoding/binary"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	webauthn "github.com/faustbrian/go-webauthn"
)

const passkeySigninCaptchaField = "captcha.passkey-bridge"

// MapCaptchaUsePasskeySignin appends only the exact authenticated bridge to the
// verifier-established self-user passkey command. Original anonymous CAPTCHA
// custody and service attribution remain distinct from that user. The complete
// base command is preserved; no other CAPTCHA field is accepted. Mapping grants
// neither freshness nor reservation authority: enlist the returned plan and the
// native risk owner in the existing coordinator's protected Work.
func MapCaptchaUsePasskeySignin(bridge risk.PasskeySigninCaptchaBridge, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	bad := func() (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	spec, ok := command.Feature()
	if !ok || !passkeySigninCaptchaOperation(spec.Operation) || bridge.MatchCommand(command) != nil {
		return bad()
	}
	for _, field := range spec.Fields {
		if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
			return bad()
		}
	}
	p := bridge.Prepared()
	wire, err := encodePasskeySigninCaptchaBridge(p)
	if err != nil {
		return bad()
	}
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: passkeySigninCaptchaField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: wire}})
	mapped, err := identity.NewFeatureCommand(spec)
	if err != nil {
		return bad()
	}
	return mapped, passkeySigninCaptchaUsePlan(p.Use), nil
}

func passkeySigninCaptchaOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-verify",
		SchemaID: "identity.passkey.signin-verify.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser})
}

func passkeySigninCaptchaUsePlan(p risk.PreparedCaptchaEvidenceUse) identitypostgres.CaptchaEvidencePlan {
	plan := captchaUsePlan(p)
	plan.PasskeySigninAnonymousFlow = p.Original.Binding.Replay.Flow.AnonymousFlow
	return plan
}

// Only this exact closed field is removed. New native fields remain part of the
// command matched by the signed bridge; no generic namespace stripping applies.
func restorePasskeySigninCaptchaUse(command identity.Command, keys []risk.EvidenceKey, policy uint64) (risk.CaptchaEvidenceUseClaim, error) {
	bridge, _, err := restorePasskeySigninCaptchaBridge(command, keys, policy)
	if err != nil {
		return risk.CaptchaEvidenceUseClaim{}, err
	}
	for _, key := range keys {
		if claim, err := key.RestoreCaptchaUse(bridge.Prepared().Use); err == nil {
			return claim, nil
		}
	}
	return risk.CaptchaEvidenceUseClaim{}, risk.ErrInvalidEvidenceExecution
}

func restorePasskeySigninCaptchaBridge(command identity.Command, keys []risk.EvidenceKey, policy uint64) (risk.PasskeySigninCaptchaBridge, identity.Command, error) {
	bad := func() (risk.PasskeySigninCaptchaBridge, identity.Command, error) {
		return risk.PasskeySigninCaptchaBridge{}, identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	spec, ok := command.Feature()
	if !ok || !passkeySigninCaptchaOperation(spec.Operation) || len(keys) < 1 || len(keys) > 16 || policy == 0 {
		return bad()
	}
	var wire []byte
	baseFields := make([]identity.FeatureField, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if field.Name == passkeySigninCaptchaField {
			if wire != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) == 0 {
				return bad()
			}
			wire = field.Value.Bytes
			continue
		}
		if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
			return bad()
		}
		baseFields = append(baseFields, field)
	}
	p, err := decodePasskeySigninCaptchaBridge(wire)
	if err != nil || p.Use.Original.Binding.PolicyVersion != policy {
		return bad()
	}
	spec.Fields = baseFields
	base, err := identity.NewFeatureCommand(spec)
	if err != nil {
		return bad()
	}
	for _, key := range keys {
		bridge, err := key.RestorePasskeySigninCaptchaBridge(p)
		if err != nil || bridge.MatchCommand(base) != nil {
			continue
		}
		return bridge, base, nil
	}
	return bad()
}

func (r *Repository) validatePasskeySigninCaptchaCurrentCommand(command identity.Command, now time.Time) error {
	spec, ok := command.Feature()
	if !ok || !passkeySigninCaptchaOperation(spec.Operation) {
		return nil
	}
	bridge, base, err := restorePasskeySigninCaptchaBridge(command, r.keys, r.policy)
	if err != nil {
		return err
	}
	for _, custody := range r.captcha {
		if custody.RecheckPasskeySigninCaptchaBridge(bridge, base, now) == nil {
			return nil
		}
	}
	return risk.ErrInvalidEvidenceExecution
}

// The retained scalar is accepted only for the closed passkey self-user schema.
// Its signed original has already been checked on admission; recovery uses the
// coordinator's retained authenticated plan, not caller-supplied replacement
// scope. Every other profile keeps its original exact subject/flow relation.
func captchaUseStorageScope(b identitypostgres.CaptchaUseReservationBinding) (string, string, error) {
	flow := b.Plan.PasskeySigninAnonymousFlow
	if flow == "" {
		if b.Command.OperationID == "identity.passkey.signin-verify" {
			return "", "", identity.ConflictError{}
		}
		return string(b.Command.UserID), b.Command.AnonymousFlowID, nil
	}
	op := identity.FeatureOperation{Owner: "passkey", OperationID: "identity.passkey.signin-verify", SchemaID: "identity.passkey.signin-verify.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
	if b.Command.ValidateFor(op) != nil || b.Command.ActorKind != authorization.SubjectUser || string(b.Command.ActorID) != string(b.Command.UserID) {
		return "", "", identity.ConflictError{}
	}
	return "", flow, nil
}

// FeatureValue bounds each byte field to 8192 bytes. This versioned closed
// binary record contains no token or assertion payload, only the complete typed
// signed CAPTCHA use and the root bridge's immutable projection.
const passkeySigninCaptchaMaxBytes = 8192

func encodePasskeySigninCaptchaBridge(p risk.PreparedPasskeySigninCaptchaBridge) ([]byte, error) {
	w := passkeyCaptchaWriter{data: []byte{1}}
	u, o := p.Use, p.Use.Original
	i, replay := o.Binding, o.Binding.Replay
	f := replay.Flow
	for _, value := range []string{i.CommandID, string(f.Kind), f.Tenant, string(f.Operation), f.Subject, f.AnonymousFlow, f.PreAuthTransaction, f.Session, f.Actor, f.ChallengeID, f.RequestFingerprint, replay.Provider, replay.Site, replay.APIProfile, replay.ConfigurationVersion} {
		w.text(value)
	}
	w.number(i.PolicyVersion)
	w.number(uint64(i.KeyVersion))
	for _, digest := range [][32]byte{i.IntentDigest, o.ConfigurationDigest, o.ProofDigest, o.Nonce, o.Signature} {
		w.digest(digest)
	}
	w.text(o.Hostname)
	w.instant(o.PreparedAt)
	w.instant(o.ExpiresAt)
	if len(replay.Keys) < 1 || len(replay.Keys) > 16 {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	w.number(uint64(len(replay.Keys)))
	for _, alias := range replay.Keys {
		w.number(uint64(alias.Version))
		w.text(alias.Fingerprint)
	}
	w.text(u.ConsumerCommandID)
	w.text(u.ConsumerActor)
	w.digest(u.EvidenceDigest)
	w.digest(u.Signature)
	w.instant(u.IssuedAt)
	w.instant(u.CheckedAt)
	w.instant(u.ExpiresAt)
	w.binding(p.FinalBinding)
	w.ceremony(p.Context)
	w.ceremony(p.CeremonyContext)
	for _, value := range []string{p.CeremonyID, p.RPID, p.Origin, string(p.UserID)} {
		w.text(value)
	}
	for _, value := range []uint64{p.RPVersion, p.CeremonyVersion, p.BeforeVersion, p.AfterVersion} {
		w.number(value)
	}
	w.instant(p.CeremonyExpiresAt)
	for _, digest := range [][32]byte{p.ResponseDigest, p.AssertionDigest, p.CommandDigest, p.Signature} {
		w.digest(digest)
	}
	if w.invalid || len(w.data) > passkeySigninCaptchaMaxBytes {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	return w.data, nil
}

func decodePasskeySigninCaptchaBridge(data []byte) (risk.PreparedPasskeySigninCaptchaBridge, error) {
	bad := func() (risk.PreparedPasskeySigninCaptchaBridge, error) {
		return risk.PreparedPasskeySigninCaptchaBridge{}, risk.ErrInvalidEvidenceExecution
	}
	if len(data) < 1 || len(data) > passkeySigninCaptchaMaxBytes || data[0] != 1 {
		return bad()
	}
	r := passkeyCaptchaReader{data: data[1:]}
	var p risk.PreparedPasskeySigninCaptchaBridge
	u, o := &p.Use, &p.Use.Original
	i, replay := &o.Binding, &o.Binding.Replay
	f := &replay.Flow
	i.CommandID, f.Kind, f.Tenant, f.Operation = r.text(), risk.FlowKind(r.text()), r.text(), risk.Action(r.text())
	f.Subject, f.AnonymousFlow, f.PreAuthTransaction, f.Session, f.Actor = r.text(), r.text(), r.text(), r.text(), r.text()
	f.ChallengeID, f.RequestFingerprint = r.text(), r.text()
	replay.Provider, replay.Site, replay.APIProfile, replay.ConfigurationVersion = r.text(), r.text(), r.text(), r.text()
	i.PolicyVersion, i.KeyVersion = r.number(), r.uint32()
	i.IntentDigest, o.ConfigurationDigest, o.ProofDigest, o.Nonce, o.Signature = r.digest(), r.digest(), r.digest(), r.digest(), r.digest()
	o.Hostname, o.PreparedAt, o.ExpiresAt = r.text(), r.instant(), r.instant()
	count := r.number()
	if count < 1 || count > 16 {
		return bad()
	}
	replay.Keys = make([]risk.CaptchaReplayDigest, int(count))
	for idx := range replay.Keys {
		replay.Keys[idx] = risk.CaptchaReplayDigest{Version: r.uint32(), Fingerprint: r.text()}
	}
	u.ConsumerCommandID, u.ConsumerActor = r.text(), r.text()
	u.EvidenceDigest, u.Signature = r.digest(), r.digest()
	u.IssuedAt, u.CheckedAt, u.ExpiresAt = r.instant(), r.instant(), r.instant()
	p.FinalBinding, p.Context, p.CeremonyContext = r.binding(), r.ceremony(), r.ceremony()
	p.CeremonyID, p.RPID, p.Origin, p.UserID = r.text(), r.text(), r.text(), identity.UserID(r.text())
	p.RPVersion, p.CeremonyVersion, p.BeforeVersion, p.AfterVersion = r.number(), r.number(), r.number(), r.number()
	p.CeremonyExpiresAt = r.instant()
	p.ResponseDigest, p.AssertionDigest, p.CommandDigest, p.Signature = r.digest(), r.digest(), r.digest(), r.digest()
	if r.invalid || len(r.data) != 0 {
		return bad()
	}
	canonical, err := encodePasskeySigninCaptchaBridge(p)
	if err != nil || !bytes.Equal(canonical, data) {
		return bad()
	}
	return p, nil
}

type passkeyCaptchaWriter struct {
	data    []byte
	invalid bool
}

func (w *passkeyCaptchaWriter) text(value string) {
	if len(value) > passkeySigninCaptchaMaxBytes || len(w.data)+2+len(value) > passkeySigninCaptchaMaxBytes {
		w.invalid = true
		return
	}
	w.data = binary.BigEndian.AppendUint16(w.data, uint16(len(value)))
	w.data = append(w.data, value...)
}
func (w *passkeyCaptchaWriter) number(value uint64) {
	w.data = binary.BigEndian.AppendUint64(w.data, value)
}
func (w *passkeyCaptchaWriter) digest(value [32]byte)   { w.data = append(w.data, value[:]...) }
func (w *passkeyCaptchaWriter) instant(value time.Time) { w.text(value.Format(time.RFC3339Nano)) }
func (w *passkeyCaptchaWriter) binding(b identity.CommandBinding) {
	for _, value := range []string{string(b.CommandID), string(b.TenantID), string(b.UserID), b.AnonymousFlowID, string(b.ActorID), string(b.ActorKind), b.OperationID, b.PolicyID} {
		w.text(value)
	}
	w.number(b.PolicyVersion)
	w.text(b.SchemaID)
	w.number(uint64(b.SchemaVersion))
	w.text(b.CorrelationID)
	w.text(b.RecordID)
	w.number(uint64(b.LinkMode))
}
func (w *passkeyCaptchaWriter) ceremony(c webauthn.CeremonyContext) {
	for _, value := range []string{string(c.CommandID), string(c.TenantID), string(c.UserID), c.AnonymousFlowID, string(c.ActorID), c.CorrelationID} {
		w.text(value)
	}
}

type passkeyCaptchaReader struct {
	data    []byte
	invalid bool
}

func (r *passkeyCaptchaReader) take(count int) []byte {
	if r.invalid || count > len(r.data) {
		r.invalid = true
		return nil
	}
	value := r.data[:count]
	r.data = r.data[count:]
	return value
}
func (r *passkeyCaptchaReader) text() string {
	length := r.take(2)
	if r.invalid {
		return ""
	}
	return string(r.take(int(binary.BigEndian.Uint16(length))))
}
func (r *passkeyCaptchaReader) number() uint64 {
	value := r.take(8)
	if r.invalid {
		return 0
	}
	return binary.BigEndian.Uint64(value)
}
func (r *passkeyCaptchaReader) uint32() uint32 {
	value := r.number()
	if value > uint64(^uint32(0)) {
		r.invalid = true
	}
	return uint32(value)
}
func (r *passkeyCaptchaReader) digest() [32]byte {
	value := r.take(32)
	if r.invalid {
		return [32]byte{}
	}
	return [32]byte(value)
}
func (r *passkeyCaptchaReader) instant() time.Time {
	text := r.text()
	value, err := time.Parse(time.RFC3339Nano, text)
	if err != nil || value.Location() != time.UTC || value.Format(time.RFC3339Nano) != text {
		r.invalid = true
	}
	return value
}
func (r *passkeyCaptchaReader) binding() identity.CommandBinding {
	b := identity.CommandBinding{CommandID: identity.CommandID(r.text()), TenantID: identity.TenantID(r.text()), UserID: identity.UserID(r.text()), AnonymousFlowID: r.text(), ActorID: identity.ActorID(r.text()), ActorKind: authorization.SubjectKind(r.text()), OperationID: r.text(), PolicyID: r.text()}
	b.PolicyVersion, b.SchemaID, b.SchemaVersion = r.number(), r.text(), r.uint32()
	b.CorrelationID, b.RecordID = r.text(), r.text()
	mode := r.number()
	if mode > uint64(^uint8(0)) {
		r.invalid = true
	}
	b.LinkMode = identity.AccountLinkMode(mode)
	return b
}
func (r *passkeyCaptchaReader) ceremony() webauthn.CeremonyContext {
	return webauthn.CeremonyContext{CommandID: identity.CommandID(r.text()), TenantID: identity.TenantID(r.text()), UserID: identity.UserID(r.text()), AnonymousFlowID: r.text(), ActorID: identity.ActorID(r.text()), CorrelationID: r.text()}
}
