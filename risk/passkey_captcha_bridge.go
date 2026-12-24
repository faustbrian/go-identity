package risk

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

// PasskeySigninCaptchaBridge authenticates the one selected anonymous-to-user
// signin transition. It is provisional input, not a verified authentication,
// current authority, journal reservation, or permission to issue a session.
// Copies share immutable state and support concurrent reads. Zero is invalid.
type PasskeySigninCaptchaBridge struct {
	state *passkeySigninCaptchaBridgeState
}

type passkeySigninCaptchaBridgeState struct {
	prepared PreparedPasskeySigninCaptchaBridge
	key      EvidenceKey
}

// PreparedPasskeySigninCaptchaBridge is private native-adapter custody, not
// transport input. Use retains every original signature and timestamp. The
// distinct bridge MAC binds the exact final command and verifier-issued facts;
// AssertionDigest is the published WebAuthn native participant's commitment to
// its complete original mutation, including RP, ceremony, response and both
// credential states. No public key, handle, bearer or new expiry is retained.
// Native codecs must explicitly encode bounded typed fields; automatic
// formatting and serialization redact or reject this value.
type PreparedPasskeySigninCaptchaBridge struct {
	Use                             PreparedCaptchaEvidenceUse
	FinalBinding                    identity.CommandBinding
	Context, CeremonyContext        webauthn.CeremonyContext
	CeremonyID, RPID, Origin        string
	UserID                          identity.UserID
	RPVersion, CeremonyVersion      uint64
	BeforeVersion, AfterVersion     uint64
	CeremonyExpiresAt               time.Time
	ResponseDigest, AssertionDigest [32]byte
	CommandDigest, Signature        [32]byte
}

// BindPasskeySigninCaptcha accepts intact opaque CAPTCHA use and an intact
// verifier-issued discoverable assertion, never caller-assembled assertion
// scalars. original is the trusted, complete original anonymous FlowPreAuth.
// Its ChallengeID must be the original WebAuthn ceremony ID, and its canonical
// RequestFingerprint must be the SHA-256 response commitment. Consumer command
// and service actor must match the verified anonymous protocol context; the
// final command must target that verified user as a SubjectUser self actor.
//
// baseCommand must be the exact closed native signin-verify command before any
// CAPTCHA fields, including its genuine webauthn.assertion.intent commitment.
// No captcha or captcha.* field is accepted or stripped here. The native codec
// may add only its fixed bridge field afterward and must reconstruct this same
// base command before Validate. This operation invokes no clock, callbacks or
// IO and does not establish freshness. Validate at locked primary time and all
// existing current-authority, one-use and atomic-finalization checks remain
// mandatory. Inputs must not be concurrently mutated; zero/foreign inputs deny.
func (c CaptchaEvidenceCustody) BindPasskeySigninCaptcha(use CaptchaEvidenceUse, original FlowContext, baseCommand identity.Command, verified webauthn.AssertionTransition) (PasskeySigninCaptchaBridge, error) {
	if c.state == nil || use.state == nil || original.state == nil || !c.state.config.Replay.state.config.Policy.state.passkeySigninCaptcha {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	m, err := verified.Mutation()
	if err != nil {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	u := use.Prepared()
	if u.Original.Binding.Replay.Flow != original.state.input {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	issue, err := (CaptchaEvidenceIssuer{state: c.state}).RestoreCaptchaIssue(u.Original)
	if err != nil {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	key := issue.state.key
	if _, err := key.RestoreCaptchaUse(u); err != nil {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	spec, err := passkeyCaptchaBaseCommand(baseCommand)
	if err != nil || !passkeyCaptchaVerifiedScope(m, spec.Binding) {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	// go-webauthn/postgres AssertionFinalization.Fields commits precisely the
	// JSON of Mutation, not a caller-selected subset or the browser response.
	wire, err := json.Marshal(m)
	if err != nil || len(wire) > 262144 {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	assertionDigest := sha256.Sum256(wire)
	clear(wire)
	if !passkeyCaptchaAssertionField(spec, assertionDigest) {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	p := PreparedPasskeySigninCaptchaBridge{
		Use: u, FinalBinding: spec.Binding, Context: m.Context, CeremonyContext: m.Ceremony.Intent.Context,
		CeremonyID: m.Ceremony.ID, RPID: m.Ceremony.Intent.RPID, Origin: m.Ceremony.Intent.Origin,
		UserID: m.Before.UserID, RPVersion: m.Ceremony.Intent.RPVersion, CeremonyVersion: m.Ceremony.Version,
		BeforeVersion: m.Before.Version, AfterVersion: m.After.Version, CeremonyExpiresAt: m.Ceremony.ExpiresAt,
		ResponseDigest: m.ResponseDigest, AssertionDigest: assertionDigest,
	}
	if !validPasskeyCaptchaBridge(p) {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	p.CommandDigest, err = passkeyCaptchaCommandDigest(key, spec)
	if err != nil {
		return PasskeySigninCaptchaBridge{}, err
	}
	p.Signature = passkeyCaptchaBridgeSignature(key, p)
	return PasskeySigninCaptchaBridge{state: &passkeySigninCaptchaBridgeState{prepared: p, key: key}}, nil
}

// RestorePasskeySigninCaptchaBridge authenticates retained original CAPTCHA
// custody and the separate bridge MAC. It never signs caller-provided facts,
// invokes callbacks, consults a clock, or renews validity. Historical restoration
// is allowed for reconciliation; Validate still denies at original expiry.
// Key possession alone establishes no journal state or permission. Inputs are
// copied and must not be mutated concurrently. Wrong/malformed custody denies.
func (k EvidenceKey) RestorePasskeySigninCaptchaBridge(p PreparedPasskeySigninCaptchaBridge) (PasskeySigninCaptchaBridge, error) {
	if _, err := k.RestoreCaptchaUse(p.Use); err != nil || !validPasskeyCaptchaBridge(p) || p.CommandDigest == ([32]byte{}) {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	want := passkeyCaptchaBridgeSignature(k, p)
	if !hmac.Equal(want[:], p.Signature[:]) {
		return PasskeySigninCaptchaBridge{}, ErrInvalidEvidenceExecution
	}
	p.Use = cloneCaptchaUse(p.Use)
	return PasskeySigninCaptchaBridge{state: &passkeySigninCaptchaBridgeState{prepared: p, key: k}}, nil
}

// Prepared returns independent native custody or zero, preserving all original
// signatures, aliases and timestamps. It does not expose a signing capability.
func (b PasskeySigninCaptchaBridge) Prepared() PreparedPasskeySigninCaptchaBridge {
	if b.state == nil {
		return PreparedPasskeySigninCaptchaBridge{}
	}
	p := b.state.prepared
	p.Use = cloneCaptchaUse(p.Use)
	return p
}

// RecheckPasskeySigninCaptchaBridge admits live use only under the current
// explicitly selected passkey signin CAPTCHA policy and original configured
// verifier/key custody. It authenticates unchanged original use, then checks
// the exact base command and both original deadlines at locked primary time.
// It invokes no clock, callbacks or IO and never rebuilds or resigns custody.
// Current journal/authority checks and atomic one-use finalization remain native
// owned. MatchCommand and key-level restoration remain integrity-only history;
// disabling the live selection must not discard that historical association.
func (c CaptchaEvidenceCustody) RecheckPasskeySigninCaptchaBridge(bridge PasskeySigninCaptchaBridge, baseCommand identity.Command, now time.Time) error {
	if c.state == nil || bridge.state == nil || !c.state.config.Replay.state.config.Policy.state.passkeySigninCaptcha {
		return ErrInvalidEvidenceExecution
	}
	p := bridge.state.prepared
	if _, err := c.RecheckUse(p.Use.Original, p.Use, now); err != nil {
		return err
	}
	return bridge.Validate(baseCommand, now)
}

// Validate checks this exact CAPTCHA-free base command at primary database UTC
// microsecond time, sampled after native locks. Both original CAPTCHA and
// ceremony exclusive expirations apply, without altering either. A signature
// does not replace current configuration/authority, original durable issuance,
// one-use reservation, command fingerprinting or atomic finalization. No IO or
// callback runs; zero, substituted commands and nonprimary time fail closed.
func (b PasskeySigninCaptchaBridge) Validate(baseCommand identity.Command, now time.Time) error {
	if b.state == nil || !databaseEvidenceTime(now) {
		return ErrInvalidEvidenceExecution
	}
	p := b.state.prepared
	// Use.CheckedAt is application time and now is database time: both
	// deadlines are judged at the later instant.
	at, ok := judgedAt(now, p.Use.CheckedAt)
	if !ok || !at.Before(p.Use.ExpiresAt) || !at.Before(p.CeremonyExpiresAt) {
		return ErrInvalidEvidenceExecution
	}
	return b.MatchCommand(baseCommand)
}

// MatchCommand checks only the exact authenticated command association, without
// consulting or interpreting time. It permits historical receipt/reconciliation
// mapping, never fresh use. Native mutation must additionally call Validate at
// locked primary time and enforce the original journal and current authority.
// baseCommand must contain no CAPTCHA fields, just as at binding. Zero denies.
func (b PasskeySigninCaptchaBridge) MatchCommand(baseCommand identity.Command) error {
	if b.state == nil {
		return ErrInvalidEvidenceExecution
	}
	p := b.state.prepared
	spec, err := passkeyCaptchaBaseCommand(baseCommand)
	if err != nil || spec.Binding != p.FinalBinding || !passkeyCaptchaAssertionField(spec, p.AssertionDigest) {
		return ErrInvalidEvidenceExecution
	}
	digest, err := passkeyCaptchaCommandDigest(b.state.key, spec)
	if err != nil || !hmac.Equal(digest[:], p.CommandDigest[:]) {
		return ErrInvalidEvidenceExecution
	}
	return nil
}

func passkeyCaptchaOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "passkey", OperationID: string(passkeySigninCaptchaAction), SchemaID: string(passkeySigninCaptchaAction) + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func passkeyCaptchaBaseCommand(command identity.Command) (identity.FeatureCommandSpec, error) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != passkeyCaptchaOperation() || spec.Binding.ValidateFor(spec.Operation) != nil || spec.Binding.ActorKind != authorization.SubjectUser || string(spec.Binding.ActorID) != string(spec.Binding.UserID) || spec.Binding.RecordID != string(spec.Binding.CommandID) {
		return identity.FeatureCommandSpec{}, ErrInvalidEvidenceExecution
	}
	for _, field := range spec.Fields {
		if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
			return identity.FeatureCommandSpec{}, ErrInvalidEvidenceExecution
		}
	}
	return spec, nil
}

func passkeyCaptchaVerifiedScope(m webauthn.AssertionMutation, b identity.CommandBinding) bool {
	i, before, after := m.Ceremony.Intent, m.Before, m.After
	if i.Kind != "get-discoverable" || len(i.UserHandle) != 0 || len(i.AllowedCredentials) != 0 || i.ResidentKeyRequired {
		return false
	}
	if m.Context.UserID != "" || m.Context.AnonymousFlowID == "" || m.Context.TenantID != b.TenantID || m.Context.CommandID != b.CommandID || m.Context.CorrelationID != b.CorrelationID {
		return false
	}
	if i.Context.TenantID != m.Context.TenantID || i.Context.UserID != "" || i.Context.AnonymousFlowID != m.Context.AnonymousFlowID || i.Context.ActorID != m.Context.ActorID {
		return false
	}
	if before.TenantID != b.TenantID || after.TenantID != before.TenantID || before.UserID != b.UserID || after.UserID != before.UserID || before.RPID != i.RPID || after.RPID != before.RPID {
		return false
	}
	return before.Algorithm == after.Algorithm && bytes.Equal(before.ID, after.ID) && len(before.ID) != 0 && len(before.UserHandle) == 32 && bytes.Equal(before.UserHandle, after.UserHandle)
}

func validPasskeyCaptchaBridge(p PreparedPasskeySigninCaptchaBridge) bool {
	f, b, v, original := p.Use.Original.Binding.Replay.Flow, p.FinalBinding, p.Context, p.CeremonyContext
	if b.ValidateFor(passkeyCaptchaOperation()) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.RecordID != string(b.CommandID) || p.UserID != b.UserID {
		return false
	}
	if f.Kind != FlowPreAuth || f.Subject != "" || f.AnonymousFlow == "" || f.Operation != passkeySigninCaptchaAction || f.Tenant != string(b.TenantID) {
		return false
	}
	if p.Use.ConsumerCommandID != string(b.CommandID) || p.Use.ConsumerCommandID != string(v.CommandID) || p.Use.ConsumerActor != string(v.ActorID) {
		return false
	}
	if v.TenantID != b.TenantID || v.UserID != "" || v.AnonymousFlowID != f.AnonymousFlow || v.CorrelationID != b.CorrelationID {
		return false
	}
	if original.TenantID != v.TenantID || original.UserID != "" || original.AnonymousFlowID != v.AnonymousFlowID || original.ActorID != v.ActorID {
		return false
	}
	if !validEvidenceCommandID(string(original.CommandID)) || original.CommandID == v.CommandID || !scopeID(original.CorrelationID) || p.CeremonyID != string(original.CommandID) || f.ChallengeID != p.CeremonyID {
		return false
	}
	if f.RequestFingerprint != base64.RawURLEncoding.EncodeToString(p.ResponseDigest[:]) || p.ResponseDigest == ([32]byte{}) || p.AssertionDigest == ([32]byte{}) {
		return false
	}
	if len(p.RPID) == 0 || len(p.RPID) > 253 || len(p.Origin) == 0 || len(p.Origin) > 2048 || !utf8.ValidString(p.RPID) || !utf8.ValidString(p.Origin) {
		return false
	}
	if p.RPVersion == 0 || p.CeremonyVersion == 0 || p.BeforeVersion == 0 || p.BeforeVersion == ^uint64(0) || p.AfterVersion != p.BeforeVersion+1 {
		return false
	}
	if !databaseEvidenceTime(p.CeremonyExpiresAt) || !p.Use.CheckedAt.Before(p.CeremonyExpiresAt) {
		return false
	}
	return true
}

func passkeyCaptchaAssertionField(spec identity.FeatureCommandSpec, digest [32]byte) bool {
	for _, field := range spec.Fields {
		if field.Name == "webauthn.assertion.intent" {
			return field.Value.Kind == identity.FeatureBytes && hmac.Equal(field.Value.Bytes, digest[:])
		}
	}
	return false
}

func passkeyCaptchaCommandDigest(k EvidenceKey, spec identity.FeatureCommandSpec) ([32]byte, error) {
	// Feature's immutable canonical projection sorts named fields and bounds
	// typed values; every binding, descriptor and feature field is committed.
	wire, err := json.Marshal(spec)
	if err != nil {
		return [32]byte{}, ErrInvalidEvidenceExecution
	}
	defer clear(wire)
	return evidenceMAC(k.digest, "identity-captcha-passkey-signin-command-v1", []string{string(wire)}), nil
}

func passkeyCaptchaBridgeSignature(k EvidenceKey, p PreparedPasskeySigninCaptchaBridge) [32]byte {
	binding, _ := json.Marshal(p.FinalBinding)
	verify, _ := json.Marshal(p.Context)
	original, _ := json.Marshal(p.CeremonyContext)
	fields := []string{string(p.Use.Signature[:]), string(binding), string(verify), string(original), p.CeremonyID, p.RPID, p.Origin, string(p.UserID), strconv.FormatUint(p.RPVersion, 10), strconv.FormatUint(p.CeremonyVersion, 10), strconv.FormatUint(p.BeforeVersion, 10), strconv.FormatUint(p.AfterVersion, 10), evidenceTime(p.CeremonyExpiresAt), string(p.ResponseDigest[:]), string(p.AssertionDigest[:]), string(p.CommandDigest[:])}
	link := evidenceMAC(k.digest, "identity-captcha-passkey-signin-bridge-linkage-v1", fields)
	return evidenceMAC(k.signing, "identity-captcha-passkey-signin-bridge-v1", append(fields, string(link[:])))
}

// Format redacts original flow, final user, command and verifier linkage.
func (PasskeySigninCaptchaBridge) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.PasskeySigninCaptchaBridge(redacted)")
}

// MarshalJSON rejects automatic serialization of authenticated bridge custody.
func (PasskeySigninCaptchaBridge) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText rejects automatic serialization of authenticated bridge custody.
func (PasskeySigninCaptchaBridge) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// Format redacts signed native bridge custody.
func (PreparedPasskeySigninCaptchaBridge) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.PreparedPasskeySigninCaptchaBridge(redacted)")
}

// MarshalJSON rejects automatic serialization of signed native bridge custody.
func (PreparedPasskeySigninCaptchaBridge) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText rejects automatic serialization of signed native bridge custody.
func (PreparedPasskeySigninCaptchaBridge) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
