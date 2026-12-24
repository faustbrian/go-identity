package risk

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CaptchaOutcome is a bounded normalized provider fact, never a risk decision.
// Zero and unknown values are malformed. No outcome grants protected authority.
type CaptchaOutcome uint8

const (
	CaptchaSolved CaptchaOutcome = iota + 1
	CaptchaRejected
	CaptchaUnavailable
	CaptchaMalformed
	CaptchaThrottled
	CaptchaCancelled
	CaptchaAmbiguous
	CaptchaUnsupported
	CaptchaBindingMismatch
)

// CaptchaString preserves absent versus present-empty provider fields.
// Unavailable must have an empty Value. Available values remain bounded facts.
type CaptchaString struct {
	Available bool
	Value     string
}

// CaptchaCapabilities is the exact selected provider API/version/tier contract.
// A later official adapter must establish these claims, not client input.
type CaptchaCapabilities struct {
	Hostname, Origin, Action, Score, ChallengeTime bool
}

// CaptchaEvidenceRequest is trusted server input, not transport authorization.
// CommandID is canonical nonzero 128-bit identity-command syntax. Flow carries
// the protected operation, not an exemption for identity.risk.captcha-verify.
type CaptchaEvidenceRequest struct {
	CommandID string
	Flow      FlowContext
}

// CaptchaVerificationRequest borrows Token for one bounded configured callback.
// The callback must not retain or mutate it. Flow/CommandID are immutable trusted
// scope. No authoritative replay fingerprint or risk decision is provided.
type CaptchaVerificationRequest struct {
	CommandID string
	Flow      FlowContext
	Token     []byte
}

// CaptchaObservation is the core's normalized projection from an official
// provider-neutral verifier, never public caller input. Exact profile and flow
// must match the configured request. ObservedAt is original verification read
// beginning, not retrieval/promotion time; ExpiresAt is original exclusive
// validity. Unsupported fields must remain unavailable, never fabricated.
// ReasonCodes are at most 32 safe 1..64-byte ASCII classifications, not error
// text. Provider-native closed-union details remain with the verifier; raw
// responses, cdata, remote address and tokens have no representation here.
type CaptchaObservation struct {
	Flow                                             FlowContext
	CommandID                                        string
	Provider, Site, APIProfile, ConfigurationVersion string
	API, Version, Tier                               string
	Outcome                                          CaptchaOutcome
	Hostname, Origin, Action                         CaptchaString
	ScoreAvailable                                   bool
	Score                                            float64
	ChallengeTime, ObservedAt, ExpiresAt             time.Time
	ReasonCodes                                      []string
}

// CaptchaEvidenceIssuerConfig is immutable startup composition, copied at New.
// Replay is the sole fingerprint owner. API/version/tier and capability claims
// are pinned independently; the official verifier must validate that profile.
// A hostname or origin binding is mandatory. Supported hostname/origin/action
// fields require exact configured values; unsupported fields forbid them.
// Hostnames are canonical lowercase ASCII DNS names; origins are canonical
// HTTPS scheme/authority only. No wildcard, Unicode, implicit normalization or
// localhost HTTP profile exists here. ScoreThreshold, when selected, requires
// score support and finite [0,1] values. Lifetime is explicit 1s..2m;
// ChallengeMaxAge is 1s..5m exactly when challenge time is supported. Timeout is
// 1s..15s and includes resolution, verification and dispatch. Callbacks/clock
// must honor context, own resources and support concurrent calls. No defaults.
// Keys are 1..16 retained independent EvidenceKey pairs; highest version issues.
type CaptchaEvidenceIssuerConfig struct {
	Replay                    CaptchaReplayPolicy
	API, Version, Tier        string
	Capabilities              CaptchaCapabilities
	Hostnames, Origins        []string
	ExpectedAction            string
	ScoreThreshold            *float64
	Lifetime, ChallengeMaxAge time.Duration
	Timeout                   time.Duration
	Clock                     func() time.Time
	Verify                    func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error)
	// SecretVerifier opts into one provider-owned immutable credential/Observe
	// handle. Verify must be nil; default callback profiles remain unchanged.
	SecretVerifier CaptchaSecretVerifier
	Keys           []EvidenceKey
	Executor       CaptchaEvidenceExecutor
}

// CaptchaEvidenceIssuer owns CAPTCHA issuance decisions through one injected
// native coordinator executor. It neither authenticates a flow nor executes
// protected mutations. It starts no goroutine, holds no callback lock and owns
// no store, transaction or private ledger. Safe concurrently when owners are.
// Zero is invalid. This is not the complete canonical risk/CAPTCHA Service.
type CaptchaEvidenceIssuer struct{ state *captchaEvidenceIssuerState }
type captchaEvidenceIssuerState struct {
	config  CaptchaEvidenceIssuerConfig
	current EvidenceKey
}

// NewCaptchaEvidenceIssuer rejects incomplete/contradictory composition without
// callbacks, clock reads or IO. All errors are redacted ErrInvalidPolicy.
func NewCaptchaEvidenceIssuer(c CaptchaEvidenceIssuerConfig) (CaptchaEvidenceIssuer, error) {
	return newCaptchaEvidenceIssuer(c, true)
}

// Both executable composition and native custody use the same immutable
// verifier/key policy. Only the executable issuer requires runtime callbacks.
func newCaptchaEvidenceIssuer(c CaptchaEvidenceIssuerConfig, runtime bool) (CaptchaEvidenceIssuer, error) {
	if c.SecretVerifier.state != nil {
		if c.Verify != nil || !c.SecretVerifier.matches(c, runtime) {
			return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
		}
		if runtime {
			c.Verify = c.SecretVerifier.state.observe
		} else {
			c.SecretVerifier = c.SecretVerifier.detached()
		}
	}
	if c.Replay.state == nil || !captchaASCII(c.API, 64) || !captchaASCII(c.Version, 32) || !captchaASCII(c.Tier, 32) || runtime && (c.Clock == nil || c.Verify == nil || c.Executor == nil) || c.Lifetime < time.Second || c.Lifetime > 2*time.Minute || c.Timeout < time.Second || c.Timeout > 15*time.Second || len(c.Keys) < 1 || len(c.Keys) > 16 || len(c.Hostnames) > 32 || len(c.Origins) > 32 || (!c.Capabilities.Hostname && !c.Capabilities.Origin) {
		return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
	}
	if runtime {
		v := reflect.ValueOf(c.Executor)
		switch v.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			if v.IsNil() {
				return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
			}
		}
	}
	if c.Capabilities.Hostname != (len(c.Hostnames) > 0) || c.Capabilities.Origin != (len(c.Origins) > 0) || c.Capabilities.Action != (c.ExpectedAction != "") || c.ExpectedAction != "" && !captchaASCII(c.ExpectedAction, 128) || c.Capabilities.ChallengeTime && (c.ChallengeMaxAge < time.Second || c.ChallengeMaxAge > 5*time.Minute) || !c.Capabilities.ChallengeTime && c.ChallengeMaxAge != 0 {
		return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
	}
	for n, host := range c.Hostnames {
		if !captchaHostname(host) || slices.Contains(c.Hostnames[:n], host) {
			return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
		}
	}
	for n, origin := range c.Origins {
		if !captchaOrigin(origin) || slices.Contains(c.Origins[:n], origin) {
			return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
		}
	}
	if c.ScoreThreshold != nil {
		if !c.Capabilities.Score || !captchaScore(*c.ScoreThreshold) {
			return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
		}
		threshold := *c.ScoreThreshold
		c.ScoreThreshold = &threshold
	}
	c.Keys, c.Hostnames, c.Origins = slices.Clone(c.Keys), slices.Clone(c.Hostnames), slices.Clone(c.Origins)
	s := &captchaEvidenceIssuerState{config: c}
	for n, key := range c.Keys {
		if key.version == 0 || key.signing == ([32]byte{}) || key.digest == ([32]byte{}) || key.signing == key.digest {
			return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
		}
		for _, old := range c.Keys[:n] {
			if old.version == key.version || old.signing == key.signing || old.digest == key.digest || old.signing == key.digest || old.digest == key.signing {
				return CaptchaEvidenceIssuer{}, ErrInvalidPolicy
			}
		}
		if key.version > s.current.version {
			s.current = key
		}
	}
	return CaptchaEvidenceIssuer{state: s}, nil
}

// CaptchaEvidenceIntent is immutable core preparation retaining no raw token.
// Prepare and authenticated native restoration construct it. Copies are safe
// for concurrent reads; zero is invalid. It binds original replay aliases and
// exact command, flow, policy and verifier configuration. Restored custody is
// recovery-only; neither form grants permission or durable commitment.
type CaptchaEvidenceIntent struct{ state *captchaEvidenceIntentState }
type captchaEvidenceIntentState struct {
	owner        *captchaEvidenceIssuerState
	request      CaptchaEvidenceRequest
	replay       CaptchaReplayIdentity
	tokenDigests map[uint32][32]byte
	native       *captchaNativeIntent
}

// CaptchaIntentBinding is copied native command/lookup metadata, never HTTP
// output. Replay aliases name one provider token. Native storage must acquire
// one winner across all aliases and retain unresolved/terminal tombstones.
// IntentDigest binds exact command scope independently of Replay.Keys.
type CaptchaIntentBinding struct {
	CommandID     string
	Replay        CaptchaReplayBinding
	PolicyVersion uint64
	KeyVersion    uint32
	IntentDigest  [32]byte
}

// Prepare derives replay identity from bounded unchanged token bytes inside
// the core. It performs no clock/provider/store work and does not retain token.
// Invalid request/token returns zero and stable redacted rejection.
func (s CaptchaEvidenceIssuer) Prepare(request CaptchaEvidenceRequest, token []byte) (CaptchaEvidenceIntent, error) {
	if s.state == nil || !validEvidenceCommandID(request.CommandID) {
		return CaptchaEvidenceIntent{}, ErrInvalidEvidenceRequest
	}
	r, err := s.state.config.Replay.Prepare(request.Flow, token)
	if err != nil {
		return CaptchaEvidenceIntent{}, ErrInvalidEvidenceRequest
	}
	digests := make(map[uint32][32]byte, len(s.state.config.Keys))
	for _, key := range s.state.config.Keys {
		digests[key.version] = evidenceMAC(key.digest, "identity-captcha-command-token-v1", []string{string(token)})
	}
	return CaptchaEvidenceIntent{state: &captchaEvidenceIntentState{owner: s.state, request: request, replay: r, tokenDigests: digests}}, nil
}

// Bindings returns independently owned native projections for every retained
// integrity/linkage version. Zero returns nil. Aliases are not new authority.
func (i CaptchaEvidenceIntent) Bindings() []CaptchaIntentBinding {
	if i.state == nil {
		return nil
	}
	if i.state.native != nil {
		return []CaptchaIntentBinding{cloneCaptchaIntentBinding(i.state.native.prepared.Binding)}
	}
	s := i.state.owner
	bindings := make([]CaptchaIntentBinding, 0, len(s.config.Keys))
	for _, key := range s.config.Keys {
		bindings = append(bindings, CaptchaIntentBinding{CommandID: i.state.request.CommandID, Replay: i.state.replay.Bindings(), PolicyVersion: s.config.Replay.state.config.Policy.state.version, KeyVersion: key.version, IntentDigest: captchaIntentDigest(i, key)})
	}
	return bindings
}

func captchaIntentDigest(i CaptchaEvidenceIntent, key EvidenceKey) [32]byte {
	if i.state.native != nil {
		if key.version == i.state.native.key.version {
			return i.state.native.prepared.Binding.IntentDigest
		}
		return [32]byte{}
	}
	fields := captchaIntentFields(i.state)
	// Replay-key rotation must not change this independently keyed commitment.
	tokenDigest := i.state.tokenDigests[key.version]
	fields = append(fields, base64.RawURLEncoding.EncodeToString(tokenDigest[:]))
	return evidenceMAC(key.digest, "identity-captcha-intent-v1", fields)
}

func captchaIntentFields(s *captchaEvidenceIntentState) []string {
	c := s.owner.config
	b, flow := s.replay.state.binding, s.request.Flow.state.input
	fields := []string{s.request.CommandID, string(flow.Kind), flow.Tenant, string(flow.Operation), flow.Subject, flow.AnonymousFlow, flow.PreAuthTransaction, flow.Session, flow.Actor, flow.ChallengeID, flow.RequestFingerprint, b.Provider, b.Site, b.APIProfile, b.ConfigurationVersion}
	return append(fields, captchaVerifierFields(c)...)
}

// Keep the original signed configuration field order unchanged. The native
// site authority uses this same owner projection, never a parallel parser.
func captchaVerifierFields(c CaptchaEvidenceIssuerConfig) []string {
	fields := []string{c.API, c.Version, c.Tier, strconv.FormatUint(c.Replay.state.config.Policy.state.version, 10), c.ExpectedAction, strconv.FormatInt(int64(c.Lifetime), 10), strconv.FormatInt(int64(c.ChallengeMaxAge), 10), strconv.FormatBool(c.Capabilities.Hostname), strconv.FormatBool(c.Capabilities.Origin), strconv.FormatBool(c.Capabilities.Action), strconv.FormatBool(c.Capabilities.Score), strconv.FormatBool(c.Capabilities.ChallengeTime)}
	if c.ScoreThreshold == nil {
		fields = append(fields, "no-score-policy")
	} else {
		fields = append(fields, strconv.FormatFloat(*c.ScoreThreshold, 'g', -1, 64))
	}
	// Explicit section counts prevent cross-list boundary ambiguity.
	fields = append(fields, strconv.Itoa(len(c.Hostnames)))
	fields = append(fields, c.Hostnames...)
	fields = append(fields, strconv.Itoa(len(c.Origins)))
	fields = append(fields, c.Origins...)
	if c.SecretVerifier.state != nil {
		credential := c.SecretVerifier.state.credential.state
		fields = append(fields, "identity-captcha-bound-provider-secret-v1", strconv.FormatUint(uint64(credential.key.version), 10), base64.RawURLEncoding.EncodeToString(credential.binding[:]))
	}
	return fields
}

// CaptchaEvidenceRef is opaque bearer custody. Reveal is an explicit transfer
// only to the authorized response encoder/encrypted journal. Possession or parse
// never grants use: native reserve/apply/finalize and authorization are required.
type CaptchaEvidenceRef struct{ value string }

func (r CaptchaEvidenceRef) Reveal() string { return r.value }

// ParseCaptchaEvidenceRef bounds canonical ce1 syntax only, not authenticity.
func ParseCaptchaEvidenceRef(value string) (CaptchaEvidenceRef, error) {
	if len(value) < 93 || len(value) > 103 {
		return CaptchaEvidenceRef{}, ErrInvalidEvidenceExecution
	}
	parts := strings.Split(value, ".")
	if len(parts) != 4 || parts[0] != "ce1" || len(parts[2]) != 43 || len(parts[3]) != 43 {
		return CaptchaEvidenceRef{}, ErrInvalidEvidenceExecution
	}
	v, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil || v == 0 || parts[1] != strconv.FormatUint(v, 10) {
		return CaptchaEvidenceRef{}, ErrInvalidEvidenceExecution
	}
	for _, part := range parts[2:] {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil || len(decoded) != 32 {
			return CaptchaEvidenceRef{}, ErrInvalidEvidenceExecution
		}
	}
	return CaptchaEvidenceRef{value: value}, nil
}

// CaptchaEvidence exposes only proven-committed safe metadata. MaxUses is one;
// the immutable bearer is not proof of its current durable state or authority.
type CaptchaEvidence struct {
	Reference           CaptchaEvidenceRef
	Provider            string
	IssuedAt, ExpiresAt time.Time
	MaxUses             uint8
}

// CaptchaEvidenceResult has zero Evidence for every noncommitted outcome.
type CaptchaEvidenceResult struct {
	Outcome  EvidenceOutcome
	Evidence CaptchaEvidence
}

// CaptchaEvidenceRecord is native-only persistence projection. Reference must
// be encrypted before storage. Times are original database UTC microseconds.
// No raw provider facts, score, reason text, token or remote address survives.
type CaptchaEvidenceRecord struct {
	Reference                                 CaptchaEvidenceRef
	Hostname                                  string
	IntentDigest, ProofDigest, EvidenceDigest [32]byte
	KeyVersion                                uint32
	IssuedAt, ExpiresAt                       time.Time
}

// CaptchaEvidenceIssue is provisional successful core verification custody,
// never issued evidence. Native execution must atomically journal the eventual
// row/result through shared Work; no method consumes or renews source validity.
type CaptchaEvidenceIssue struct{ state *captchaEvidenceIssueState }
type captchaEvidenceIssueState struct {
	intent                CaptchaEvidenceIntent
	key                   EvidenceKey
	proof, nonce          [32]byte
	preparedAt, expiresAt time.Time
	hostname              string
}

// Intent returns original immutable request custody; zero returns zero.
func (i CaptchaEvidenceIssue) Intent() CaptchaEvidenceIntent {
	if i.state == nil {
		return CaptchaEvidenceIntent{}
	}
	return i.state.intent
}

// Materialize creates only a provisional database-time-bound candidate. The
// executor must journal it and the command result atomically before disclosure.
// Exact original exclusive expiry wins; equal primary time gives equal candidate.
func (i CaptchaEvidenceIssue) Materialize(now time.Time) (CaptchaEvidenceRecord, error) {
	if i.state == nil || !databaseEvidenceTime(now) {
		return CaptchaEvidenceRecord{}, ErrInvalidEvidenceExecution
	}
	// preparedAt is application time and now is database time: expiry is
	// judged at the later of the two, and now stays the record's IssuedAt.
	if at, ok := judgedAt(now, i.state.preparedAt); !ok || !at.Before(i.state.expiresAt) {
		return CaptchaEvidenceRecord{}, ErrInvalidEvidenceExecution
	}
	s := i.state
	r := CaptchaEvidenceRecord{IntentDigest: captchaIntentDigest(s.intent, s.key), Hostname: s.hostname, ProofDigest: s.proof, KeyVersion: s.key.version, IssuedAt: now, ExpiresAt: s.expiresAt}
	nonce := base64.RawURLEncoding.EncodeToString(s.nonce[:])
	sig := captchaSignature(s.key, r, nonce)
	r.Reference = CaptchaEvidenceRef{value: "ce1." + strconv.FormatUint(uint64(s.key.version), 10) + "." + nonce + "." + base64.RawURLEncoding.EncodeToString(sig[:])}
	r.EvidenceDigest = evidenceMAC(s.key.digest, "identity-captcha-lookup-v1", []string{s.intent.state.request.Flow.state.input.Tenant, r.Reference.value})
	return r, nil
}
func captchaSignature(k EvidenceKey, r CaptchaEvidenceRecord, nonce string) [32]byte {
	return evidenceMAC(k.signing, "identity-captcha-bearer-v1", []string{strconv.FormatUint(uint64(r.KeyVersion), 10), base64.RawURLEncoding.EncodeToString(r.IntentDigest[:]), base64.RawURLEncoding.EncodeToString(r.ProofDigest[:]), r.Hostname, evidenceTime(r.IssuedAt), evidenceTime(r.ExpiresAt), nonce})
}
func validCaptchaRecord(i CaptchaEvidenceIntent, r CaptchaEvidenceRecord) bool {
	if i.state != nil && i.state.native != nil {
		want, err := captchaNativeIssue(i).Materialize(r.IssuedAt)
		return err == nil && want == r
	}
	if i.state == nil || !databaseEvidenceTime(r.IssuedAt) || !databaseEvidenceTime(r.ExpiresAt) || !r.ExpiresAt.After(r.IssuedAt) || r.ExpiresAt.Sub(r.IssuedAt) > i.state.owner.config.Lifetime+captchaRecordLead || r.ProofDigest == ([32]byte{}) {
		return false
	}
	c := i.state.owner.config
	if c.Capabilities.Hostname && (!captchaHostname(r.Hostname) || !slices.Contains(c.Hostnames, r.Hostname)) || !c.Capabilities.Hostname && r.Hostname != "" {
		return false
	}
	if _, err := ParseCaptchaEvidenceRef(r.Reference.value); err != nil {
		return false
	}
	for _, key := range i.state.owner.config.Keys {
		if key.version != r.KeyVersion || r.IntentDigest != captchaIntentDigest(i, key) {
			continue
		}
		parts := strings.Split(r.Reference.value, ".")
		if parts[1] != strconv.FormatUint(uint64(key.version), 10) {
			return false
		}
		sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
		if err != nil {
			return false
		}
		want := captchaSignature(key, r, parts[2])
		lookup := evidenceMAC(key.digest, "identity-captcha-lookup-v1", []string{i.state.request.Flow.state.input.Tenant, r.Reference.value})
		return hmac.Equal(sig, want[:]) && hmac.Equal(r.EvidenceDigest[:], lookup[:])
	}
	return false
}

// CaptchaEvidenceExecution is an attested native outcome, not inferred commit.
// Its constructor checks integrity, not database existence or one-use state.
type CaptchaEvidenceExecution struct {
	state *captchaEvidenceExecutionState
}
type captchaEvidenceExecutionState struct {
	intent   CaptchaEvidenceIntent
	outcome  EvidenceOutcome
	record   CaptchaEvidenceRecord
	original CaptchaEvidenceIssue
}

// NewCaptchaEvidenceExecution authenticates original records, including expired
// historical ones. Noncommitted classifications require an exactly zero record.
func NewCaptchaEvidenceExecution(i CaptchaEvidenceIntent, o EvidenceOutcome, r CaptchaEvidenceRecord) (CaptchaEvidenceExecution, error) {
	if i.state == nil || o < EvidenceMissing || o > EvidenceCommitted || o != EvidenceCommitted && r != (CaptchaEvidenceRecord{}) || o == EvidenceCommitted && !validCaptchaRecord(i, r) {
		return CaptchaEvidenceExecution{}, ErrInvalidEvidenceExecution
	}
	return CaptchaEvidenceExecution{state: &captchaEvidenceExecutionState{intent: i, outcome: o, record: r}}, nil
}

// CaptchaEvidenceExecutor is the official durable adapter's shared-coordinator
// seam, not application glue. Resolve authorizes/reconciles exact primary command
// before Missing or terminal claims. Execute acquires one replay-alias winner,
// rechecks original validity, and atomically journals evidence plus command result.
// Unknown discloses nothing and never permits provider/replacement retry. Each
// method honors bounded context, supports concurrency and owns cleanup. Native
// reserve/apply/finalize for later protected use are separate required behavior.
type CaptchaEvidenceExecutor interface {
	Resolve(context.Context, CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error)
	Execute(context.Context, CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error)
}

// Issue first resolves the prepared original command before provider work. Only
// proven Missing can verify the exact original raw token once. All non-solved,
// malformed, unsupported, mismatched, expired or below-threshold facts deny
// issuance. This is CAPTCHA-evidence admission, not full risk assessment: later
// protected evaluation owns all other signals and low-risk independent step-up.
// Errors from providers never become positive facts. Executor ambiguity or late
// acknowledgement returns Unknown with no bearer; use Recover, not a new intent.
func (s CaptchaEvidenceIssuer) Issue(ctx context.Context, i CaptchaEvidenceIntent, token []byte) (CaptchaEvidenceResult, error) {
	return s.issue(ctx, i, token, nil)
}

// CaptchaDenialOutage classifies one observed denial from IssueObserving. It
// reports true for a retryable outage: cancellation, deadline or local clock
// failure, a transient, unusable, zero or unknown provider outcome, or a
// solved observation refused for a deployment or adapter fault. A definite
// answer about the client's response (rejected, binding mismatch, or solved
// but refused for its hostname, origin, action, score or validity window) is
// false even when the provider adapter returns its error alongside it.
func CaptchaDenialOutage(o CaptchaObservation, cause error) bool {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) || errors.Is(cause, ErrInvalidContext) || errors.Is(cause, errCaptchaObservationFault) {
		return true
	}
	switch o.Outcome {
	case CaptchaRejected, CaptchaBindingMismatch, CaptchaSolved:
		return false
	case CaptchaUnavailable, CaptchaMalformed, CaptchaThrottled, CaptchaCancelled, CaptchaAmbiguous, CaptchaUnsupported:
		return true
	default:
		// A zero or unknown outcome is never a definite answer.
		return true
	}
}

// IssueObserving is Issue that also reports each denial after verification
// to observe: the provider's normalized observation and the joined provider
// or local cause, which is non-nil for provider errors, cancellation and
// timeout. It works for callback and secret verifiers alike. observe must be
// bounded and must not retain the observation; it cannot change the result.
func (s CaptchaEvidenceIssuer) IssueObserving(ctx context.Context, i CaptchaEvidenceIntent, token []byte, observe func(CaptchaObservation, error)) (CaptchaEvidenceResult, error) {
	if observe == nil {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	return s.issue(ctx, i, token, func(o CaptchaObservation, cause error) error {
		observe(o, cause)
		return nil
	})
}

func (s CaptchaEvidenceIssuer) issue(ctx context.Context, i CaptchaEvidenceIntent, token []byte, rejected func(CaptchaObservation, error) error) (CaptchaEvidenceResult, error) {
	if ctx == nil || s.state == nil || i.state == nil || i.state.owner != s.state || i.state.native != nil {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	if err := ctx.Err(); err != nil {
		return CaptchaEvidenceResult{}, err
	}
	// Re-derive through the original policy, never accept adapter fingerprints.
	replay, err := s.state.config.Replay.Prepare(i.state.request.Flow, token)
	if err != nil || !slices.Equal(replay.Bindings().Keys, i.state.replay.Bindings().Keys) {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	start := s.state.config.Clock()
	if !validTime(start) {
		return CaptchaEvidenceResult{}, ErrInvalidContext
	}
	bounded, cancel := context.WithTimeout(ctx, s.state.config.Timeout)
	defer cancel()
	recovered, err := s.state.config.Executor.Resolve(bounded, i)
	now := s.state.config.Clock()
	if err != nil || bounded.Err() != nil || evaluationTime(now, start, start, s.state.config.Timeout) != nil {
		return captchaUnknown()
	}
	result, err := captchaExecutionResult(i, recovered)
	if err != nil || result.Outcome != EvidenceMissing {
		return result, err
	}
	verifiedAt := now
	facts, verifyErr := s.state.config.Verify(bounded, CaptchaVerificationRequest{CommandID: i.state.request.CommandID, Flow: i.state.request.Flow, Token: token})
	// observed reaches only the observer; the caller's error is cause.
	denyObserved := func(cause, observed error) (CaptchaEvidenceResult, error) {
		if rejected != nil {
			cause = errors.Join(cause, rejected(facts, errors.Join(verifyErr, cause, observed)))
		}
		return CaptchaEvidenceResult{Outcome: EvidenceDenied}, cause
	}
	deny := func(cause error) (CaptchaEvidenceResult, error) { return denyObserved(cause, nil) }
	now = s.state.config.Clock()
	if err := bounded.Err(); err != nil {
		return deny(err)
	}
	if err := evaluationTime(now, verifiedAt, start, s.state.config.Timeout); err != nil {
		return deny(err)
	}
	if verifyErr != nil {
		return deny(nil)
	}
	expires, refusal := s.admitFacts(i, facts, verifiedAt, now)
	switch refusal {
	case captchaAdmitted:
	case captchaFault:
		return denyObserved(nil, errCaptchaObservationFault)
	case captchaDefinite:
		return deny(nil)
	default:
		return denyObserved(nil, errCaptchaObservationFault)
	}
	preparedAt := now.UTC().Truncate(time.Microsecond)
	if preparedAt.Before(now) {
		preparedAt = preparedAt.Add(time.Microsecond)
	}
	expires = expires.UTC().Truncate(time.Microsecond)
	if !preparedAt.Before(expires) {
		return deny(nil)
	}
	state := &captchaEvidenceIssueState{intent: i, key: s.state.current, preparedAt: preparedAt, expiresAt: expires, proof: captchaProof(s.state.current, facts), hostname: facts.Hostname.Value}
	_, _ = rand.Read(state.nonce[:])
	issue := CaptchaEvidenceIssue{state: state}
	executed, err := s.state.config.Executor.Execute(bounded, issue)
	finished := s.state.config.Clock()
	if err != nil || bounded.Err() != nil || evaluationTime(finished, now, start, s.state.config.Timeout) != nil {
		return captchaUnknown()
	}
	result, err = captchaExecutionResult(i, executed)
	if err != nil || result.Outcome == EvidenceMissing {
		return CaptchaEvidenceResult{Outcome: EvidenceUnknown}, ErrInvalidEvidenceExecution
	}
	if result.Outcome == EvidenceCommitted {
		r := executed.state.record
		candidate, materializeErr := issue.Materialize(r.IssuedAt)
		if materializeErr != nil || candidate != r {
			// Concurrent exact submission may have won after our absence read.
			// Require primary reconciliation of that exact historical record.
			replayed, resolveErr := s.state.config.Executor.Resolve(bounded, i)
			if resolveErr != nil || bounded.Err() != nil || evaluationTime(s.state.config.Clock(), finished, start, s.state.config.Timeout) != nil {
				return captchaUnknown()
			}
			original, replayErr := captchaExecutionResult(i, replayed)
			if replayErr != nil || original.Outcome != EvidenceCommitted || replayed.state.record != r {
				return CaptchaEvidenceResult{Outcome: EvidenceUnknown}, ErrInvalidEvidenceExecution
			}
			return original, nil
		}
	}
	return result, nil
}

// Recover reconciles only exact prepared command custody. No raw token, provider
// verification or issuance is needed or permitted, even for a Missing result.
// Recovered times are conserved; historical expiry is not current-use authority.
func (s CaptchaEvidenceIssuer) Recover(ctx context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceResult, error) {
	if ctx == nil || s.state == nil || i.state == nil || i.state.owner != s.state {
		return CaptchaEvidenceResult{}, ErrInvalidEvidenceRequest
	}
	if err := ctx.Err(); err != nil {
		return CaptchaEvidenceResult{}, err
	}
	start := s.state.config.Clock()
	if !validTime(start) {
		return CaptchaEvidenceResult{}, ErrInvalidContext
	}
	bounded, cancel := context.WithTimeout(ctx, s.state.config.Timeout)
	defer cancel()
	e, err := s.state.config.Executor.Resolve(bounded, i)
	if err != nil || bounded.Err() != nil || evaluationTime(s.state.config.Clock(), start, start, s.state.config.Timeout) != nil {
		return captchaUnknown()
	}
	return captchaExecutionResult(i, e)
}
func captchaUnknown() (CaptchaEvidenceResult, error) {
	return CaptchaEvidenceResult{Outcome: EvidenceUnknown}, ErrEvidenceUnavailable
}
func captchaExecutionResult(i CaptchaEvidenceIntent, e CaptchaEvidenceExecution) (CaptchaEvidenceResult, error) {
	if e.state == nil || e.state.intent.state != i.state {
		return CaptchaEvidenceResult{Outcome: EvidenceUnknown}, ErrInvalidEvidenceExecution
	}
	r := CaptchaEvidenceResult{Outcome: e.state.outcome}
	if r.Outcome == EvidenceCommitted {
		v := e.state.record
		if !validCaptchaRecord(i, v) {
			return CaptchaEvidenceResult{Outcome: EvidenceUnknown}, ErrInvalidEvidenceExecution
		}
		r.Evidence = CaptchaEvidence{Reference: v.Reference, Provider: i.state.replay.state.binding.Provider, IssuedAt: v.IssuedAt, ExpiresAt: v.ExpiresAt, MaxUses: 1}
	}
	return r, nil
}

// captchaRefusal is why admitFacts refused an observation: a definite
// answer about the client's response, or a deployment or adapter fault.
type captchaRefusal uint8

const (
	captchaAdmitted captchaRefusal = iota
	captchaDefinite
	captchaFault
)

// errCaptchaObservationFault reports to an IssueObserving observer that a
// solved observation was refused for a deployment or adapter fault (wrong
// provider, site, API, version, tier or configuration version, a wrong
// command or flow echo, or malformed fields), which is an outage.
var errCaptchaObservationFault = errors.New("risk: CAPTCHA observation fault")

func (s CaptchaEvidenceIssuer) admitFacts(i CaptchaEvidenceIntent, f CaptchaObservation, verifiedAt, now time.Time) (time.Time, captchaRefusal) {
	c, b := s.state.config, i.state.replay.state.binding
	if f.Outcome != CaptchaSolved {
		// The normalized outcome itself classifies a non-solved answer.
		return time.Time{}, captchaDefinite
	}
	if f.Flow.state == nil || f.Flow.state.input != b.Flow || f.CommandID != i.state.request.CommandID || f.Provider != b.Provider || f.Site != b.Site || f.APIProfile != b.APIProfile || f.ConfigurationVersion != b.ConfigurationVersion || f.API != c.API || f.Version != c.Version || f.Tier != c.Tier || len(f.ReasonCodes) > 32 {
		return time.Time{}, captchaFault
	}
	for _, reason := range f.ReasonCodes {
		if !captchaASCII(reason, 64) {
			return time.Time{}, captchaFault
		}
	}
	if !captchaField(f.Hostname, c.Capabilities.Hostname, 253) || !captchaField(f.Origin, c.Capabilities.Origin, 512) || !captchaField(f.Action, c.Capabilities.Action, 128) || f.ScoreAvailable != c.Capabilities.Score || !captchaScore(f.Score) || !f.ScoreAvailable && f.Score != 0 || !c.Capabilities.ChallengeTime && !f.ChallengeTime.IsZero() || !validTime(f.ObservedAt) || !validTime(f.ExpiresAt) {
		return time.Time{}, captchaFault
	}
	// Only what the client's response carries is a definite refusal.
	if c.Capabilities.Hostname && (!captchaHostname(f.Hostname.Value) || !slices.Contains(c.Hostnames, f.Hostname.Value)) || c.Capabilities.Origin && (!captchaOrigin(f.Origin.Value) || !slices.Contains(c.Origins, f.Origin.Value)) || c.Capabilities.Action && f.Action.Value != c.ExpectedAction || c.ScoreThreshold != nil && f.Score < *c.ScoreThreshold {
		return time.Time{}, captchaDefinite
	}
	// An adapter clock ahead of the issuer, a malformed window, or an adapter
	// lifetime above the issuer's would refuse every user: faults.
	if f.ObservedAt.After(now) || !f.ExpiresAt.After(f.ObservedAt) || f.ExpiresAt.Sub(f.ObservedAt) > c.Lifetime {
		return time.Time{}, captchaFault
	}
	if !now.Before(f.ExpiresAt) {
		return time.Time{}, captchaDefinite
	}
	// The callback cannot renew validity by reporting completion as its read
	// beginning. Preserve earlier provider expiry while independently capping
	// the interval at the core-owned invocation horizon.
	expires := earlierEvidenceExpiry(f.ExpiresAt, verifiedAt.Add(c.Lifetime))
	if c.Capabilities.ChallengeTime {
		if !validTime(f.ChallengeTime) {
			return time.Time{}, captchaFault
		}
		if f.ChallengeTime.After(f.ObservedAt) || !now.Before(f.ChallengeTime.Add(c.ChallengeMaxAge)) {
			return time.Time{}, captchaDefinite
		}
		expires = earlierEvidenceExpiry(expires, f.ChallengeTime.Add(c.ChallengeMaxAge))
	}
	return expires, captchaAdmitted
}
func captchaProof(k EvidenceKey, f CaptchaObservation) [32]byte {
	fields := []string{f.Provider, f.Site, f.APIProfile, f.ConfigurationVersion, f.API, f.Version, f.Tier, strconv.Itoa(int(f.Outcome)), strconv.FormatBool(f.Hostname.Available), f.Hostname.Value, strconv.FormatBool(f.Origin.Available), f.Origin.Value, strconv.FormatBool(f.Action.Available), f.Action.Value, strconv.FormatBool(f.ScoreAvailable), strconv.FormatFloat(f.Score, 'g', -1, 64), evidenceTime(f.ChallengeTime), evidenceTime(f.ObservedAt), evidenceTime(f.ExpiresAt)}
	fields = append(fields, f.ReasonCodes...)
	return evidenceMAC(k.digest, "identity-captcha-proof-v1", fields)
}
func captchaASCII(s string, max int) bool {
	if len(s) < 1 || len(s) > max {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
func captchaField(s CaptchaString, supported bool, max int) bool {
	if !supported {
		return !s.Available && s.Value == ""
	}
	return s.Available && captchaASCII(s.Value, max)
}
func captchaScore(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1 }
func captchaHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, b := range []byte(label) {
			if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return false
			}
		}
	}
	return true
}
func captchaOrigin(s string) bool {
	if !captchaASCII(s, 512) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || !captchaHostname(u.Hostname()) || u.Host != u.Hostname() && u.Port() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || n == 443 || port != strconv.FormatUint(n, 10) {
			return false
		}
	}
	return u.String() == s
}

// All correlated runtime/native values refuse implicit custody export.
func (CaptchaString) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaString(redacted)")
}
func (CaptchaString) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaString) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceRequest(redacted)")
}
func (CaptchaEvidenceRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaVerificationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaVerificationRequest(redacted)")
}
func (CaptchaVerificationRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaVerificationRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaObservation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaObservation(redacted)")
}
func (CaptchaObservation) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaObservation) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIssuerConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceIssuerConfig(redacted)")
}
func (CaptchaEvidenceIssuerConfig) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaEvidenceIssuerConfig) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaEvidenceIssuer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceIssuer(redacted)")
}
func (CaptchaEvidenceIssuer) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIssuer) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIntent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceIntent(redacted)")
}
func (CaptchaEvidenceIntent) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIntent) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaIntentBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaIntentBinding(redacted)")
}
func (CaptchaIntentBinding) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaIntentBinding) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRef) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceRef(redacted)")
}
func (CaptchaEvidenceRef) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRef) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidence) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidence(redacted)")
}
func (CaptchaEvidence) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidence) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceResult(redacted)")
}
func (CaptchaEvidenceResult) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceResult) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceRecord(redacted)")
}
func (CaptchaEvidenceRecord) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceRecord) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIssue) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceIssue(redacted)")
}
func (CaptchaEvidenceIssue) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceIssue) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceExecution) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaEvidenceExecution(redacted)")
}
func (CaptchaEvidenceExecution) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaEvidenceExecution) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
