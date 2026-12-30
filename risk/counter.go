package risk

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
)

var (
	// ErrInvalidCounterCommand identifies invalid scope, dimensions or dispatch ownership.
	ErrInvalidCounterCommand = errors.New("risk: invalid counter command")
	// ErrInvalidCounterResult identifies incomplete or inconsistent adapter declarations.
	ErrInvalidCounterResult = errors.New("risk: invalid counter result")
	// ErrUnsupportedCounterPhase prevents independent mutation of protected-command counters.
	ErrUnsupportedCounterPhase = errors.New("risk: unsupported counter phase")
	// ErrSensitiveSerialization prevents accidental export of sensitive projections.
	ErrSensitiveSerialization = errors.New("risk: sensitive serialization forbidden")
)

// Subject contains only trusted server-resolved, canonical dimension values.
// Exact profile dimensions must be present and all other fields empty. Network
// is parsed as one bounded full IPv4/IPv6 address, never a subnet or zone. The
// caller owns identifier normalization and trusted-proxy/device provenance;
// accepting this structural value does not establish either authority.
type Subject struct {
	Network, Device, IdentifierDigest string
	User, Session, Actor, Resource    string
}

func (Subject) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, "risk.Subject(redacted)") }
func (Subject) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (Subject) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// CounterDigestKey owns an immutable copy of versioned HMAC key material. Zero
// is invalid; copies share private immutable storage. Go offers no guaranteed
// memory erasure. Automatic formatting/serialization never exports the secret.
type CounterDigestKey struct {
	version uint32
	secret  []byte
}

// NewCounterDigestKey accepts a positive version and 32..128 secret bytes. It
// copies input and never retains caller-owned mutable storage.
func NewCounterDigestKey(version uint32, secret []byte) (CounterDigestKey, error) {
	if version == 0 || len(secret) < 32 || len(secret) > 128 {
		return CounterDigestKey{}, ErrInvalidPolicy
	}
	return CounterDigestKey{version: version, secret: slices.Clone(secret)}, nil
}

// Version returns non-secret rotation metadata, or zero for the invalid key.
// Version equality alone does not authenticate key custody or a counter scope.
func (k CounterDigestKey) Version() uint32 { return k.version }

// SameCounterDigestKeys reports whether a and b hold the same keys: the same
// versions, each with the same secret. Owners that charge one operation must
// hold the same keys, or the second owner's charge is refused by the counter
// key history. It compares secrets in constant time, never discloses them,
// and answers false for an empty, invalid or repeated-version key set.
func SameCounterDigestKeys(a, b []CounterDigestKey) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	index := make(map[uint32][]byte, len(a))
	for _, k := range a {
		if k.version == 0 || len(k.secret) == 0 {
			return false
		}
		if _, repeated := index[k.version]; repeated {
			return false
		}
		index[k.version] = k.secret
	}
	matched := make(map[uint32]bool, len(b))
	for _, k := range b {
		secret, ok := index[k.version]
		if !ok || matched[k.version] || subtle.ConstantTimeCompare(secret, k.secret) != 1 {
			return false
		}
		matched[k.version] = true
	}
	return true
}

func (CounterDigestKey) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterDigestKey(redacted)")
}
func (CounterDigestKey) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CounterDigestKey) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// CounterKey is an adapter-only storage projection, not a bearer or risk proof.
// Encoded is bounded to 64 bytes and contains a versioned keyed digest only.
type CounterKey struct {
	Version uint32
	Encoded string
}

func (CounterKey) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "risk.CounterKey(redacted)") }

// CounterTarget names one logical counter and its retained digest-version
// aliases. Aliases MUST be reconciled as one logical mutation, not summed or
// treated as independent new windows. Stores must validate the complete key set
// against their authoritative rotation history before mutation.
type CounterTarget struct {
	Dimension Dimension
	Keys      []CounterKey
}

func (CounterTarget) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterTarget(redacted)")
}

// CounterBinding is the owned adapter projection. PreparedAt bounds admission,
// not storage time or replay identity. The fingerprint fixes scope, phase,
// policy and every dimension key; adapters preserve original recorded outcomes.
// Raw dimension values and secret keys are absent. This is not public HTTP data.
type CounterBinding struct {
	Tenant        string
	Operation     Action
	Attempt       string
	Phase         Phase
	PolicyVersion uint64
	PreparedAt    time.Time
	Window        time.Duration
	Limit         uint64
	Fingerprint   string
	Targets       []CounterTarget
}

func (CounterBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterBinding(redacted)")
}

// CounterCommand is opaque, immutable and bound to its preparing ephemeral
// coordinator or command-owned policy. These authority lanes are disjoint;
// storage projections cannot confer dispatch authority. It declares exactly
// one attempt, not an arbitrary increment.
type CounterCommand struct{ state *counterCommand }
type counterCommand struct {
	owner        *counterCoordinator
	commandOwner *commandCounterPolicy
	binding      CounterBinding
	profile      Profile
}

func (CounterCommand) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterCommand(redacted)")
}
func (CounterCommand) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CounterCommand) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// ValidateConfiguration authenticates this opaque ephemeral command against a
// store's exact immutable Policy and complete newest-first retained key custody.
// Use the same Policy value when constructing the store and its coordinator;
// independently constructed equivalent policy values are distinct authorities.
// Every retained key's version and secret must match, including older aliases.
// Zero, protected commands and foreign/incomplete custody fail redacted with
// ErrInvalidCounterCommand. This bounded pure check dispatches no store, clock,
// callback or IO and retains no inputs. Inputs must not be mutated concurrently.
// Matching configuration grants no mutation, commit, epoch-health or freshness
// proof; those checks remain the ephemeral adapter's responsibility.
func (c CounterCommand) ValidateConfiguration(policy Policy, keys []CounterDigestKey) error {
	if c.state == nil || c.state.owner == nil || c.state.commandOwner != nil || policy.state == nil || c.state.owner.policy.state != policy.state || len(keys) != len(c.state.owner.keys) {
		return ErrInvalidCounterCommand
	}
	for i, expected := range c.state.owner.keys {
		if keys[i].version != expected.version || !hmac.Equal(keys[i].secret, expected.secret) {
			return ErrInvalidCounterCommand
		}
	}
	return nil
}

// Bindings returns independent slice projections for the named storage adapter.
// Zero returns an empty invalid projection; projection is never authority.
func (c CounterCommand) Bindings() CounterBinding {
	if c.state == nil {
		return CounterBinding{}
	}
	b := c.state.binding
	b.Targets = slices.Clone(b.Targets)
	for i := range b.Targets {
		b.Targets[i].Keys = slices.Clone(b.Targets[i].Keys)
	}
	return b
}

// Counter is an attributable post-mutation snapshot, not a before-state hint.
// Value zero is valid. Stores count logical attempts without wrapping uint64,
// preserve original window boundaries and use authoritative storage time.
// ObservedAt is the original authoritative read beginning, preserved through
// replay and promotion; returning a stored snapshot must never refresh it.
type Counter struct {
	Kind                             string
	Value                            uint64
	ObservedAt                       time.Time
	WindowStartedAt, WindowExpiresAt time.Time
}

// CounterOutcome distinguishes an authoritative complete mutation, proven no
// mutation and ambiguity. Zero is invalid. Unknown permits no automatic retry.
type CounterOutcome uint8

const (
	CounterCommitted CounterOutcome = iota + 1
	CounterNotCommitted
	CounterUnknown
)

// CounterResult is an immutable adapter declaration for one exact command.
// It does not authenticate the store: only a configured owned adapter may
// supply it. Construction/structural validation grants no credential authority.
type CounterResult struct{ state *counterResult }
type counterResult struct {
	fingerprint string
	outcome     CounterOutcome
	snapshot    []Counter
}

func (CounterResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterResult(redacted)")
}

// Declaration returns this adapter's original outcome and an independent
// snapshot copy only for a matching logical command fingerprint. Zero or
// mismatched values return no facts and ErrInvalidCounterResult. Repreparing
// the same logical command may change PreparedAt, but cannot change the
// declaration's original observation or window timestamps.
//
// This pure, concurrent-safe projection is for the configured owned journal,
// not HTTP output or dispatch/health authority. It samples no clock, performs
// no IO and does not authenticate the supplying adapter. Even expired results
// must retain commit truth for durable conservation; the journal must validate
// its original attempt/configuration, and admission must separately recheck
// current primary/native eligibility and original evidence freshness.
func (r CounterResult) Declaration(command CounterCommand) (CounterOutcome, []Counter, error) {
	if r.state == nil || command.state == nil || r.state.fingerprint != command.state.binding.Fingerprint {
		return 0, nil, ErrInvalidCounterResult
	}
	return r.state.outcome, slices.Clone(r.state.snapshot), nil
}

// NewCounterResult admits the exact complete post-mutation snapshot, or an
// explicit noncommit/unknown result with no snapshot. Duplicate, missing,
// foreign kinds and invalid window bounds return zero and a redacted error.
// Current freshness is checked separately when the result is consumed.
// For command-owned counters, open-Work SQL is provisional: the native adapter
// may declare CounterCommitted only after the owning coordinator proves commit.
func NewCounterResult(command CounterCommand, outcome CounterOutcome, snapshot []Counter) (CounterResult, error) {
	if command.state == nil || outcome < CounterCommitted || outcome > CounterUnknown {
		return CounterResult{}, ErrInvalidCounterResult
	}
	b := command.state.binding
	if outcome != CounterCommitted {
		if len(snapshot) != 0 {
			return CounterResult{}, ErrInvalidCounterResult
		}
	} else {
		if len(snapshot) != len(b.Targets) {
			return CounterResult{}, ErrInvalidCounterResult
		}
		seen := make(map[string]bool, len(snapshot))
		for _, counter := range snapshot {
			if len(counter.Kind) > 64 || seen[counter.Kind] || !validTime(counter.ObservedAt) || !validTime(counter.WindowStartedAt) || !validTime(counter.WindowExpiresAt) || !counter.WindowExpiresAt.After(counter.WindowStartedAt) || counter.WindowExpiresAt.Sub(counter.WindowStartedAt) > b.Window {
				return CounterResult{}, ErrInvalidCounterResult
			}
			found := false
			for _, target := range b.Targets {
				if counter.Kind == string(target.Dimension) {
					found = true
				}
			}
			if !found {
				return CounterResult{}, ErrInvalidCounterResult
			}
			seen[counter.Kind] = true
		}
	}
	return CounterResult{state: &counterResult{fingerprint: b.Fingerprint, outcome: outcome, snapshot: slices.Clone(snapshot)}}, nil
}

// CounterStore is the sole configured ephemeral mutation authority. Mutate
// must atomically mutate the exact logical command and return its original
// post-state for a same-fingerprint replay. It must reject foreign replays,
// incomplete rotation aliases and unhealthy/lost epochs. PostgreSQL's existing
// journal owns recovery; Valkey owns only the ephemeral windows. Errors with no
// complete direct result mean unknown, never noncommit. Stores must honor bounded
// contexts and close resources; the core never retries or starts a goroutine.
type CounterStore interface {
	Mutate(context.Context, CounterCommand) (CounterResult, error)
}

// CounterCoordinatorConfig pins explicit policy, owned ephemeral store, clock,
// deadline and newest-first retained digest keys. At most four versions are
// supported. All unretired active-window keys must be supplied; the adapter
// must reject removal not proven by durable rotation/retirement authority.
// No lockout or journal authority can be configured through this counter path.
type CounterCoordinatorConfig struct {
	Policy  Policy
	Store   CounterStore
	Clock   func() time.Time
	Timeout time.Duration
	Keys    []CounterDigestKey
}

// CounterCoordinator owns phase admission, key derivation and post-state
// normalization, not counter algorithms/storage, lockouts, audit or journal
// recovery. It is immutable and concurrency safe when its store/clock are.
// It starts no goroutine and needs no shutdown. Zero is invalid.
type CounterCoordinator struct{ state *counterCoordinator }
type counterCoordinator struct {
	policy  Policy
	store   CounterStore
	clock   func() time.Time
	timeout time.Duration
	keys    []CounterDigestKey
}

// NewCounterCoordinator validates bounded configuration without store access.
// The key list is copied; secret key values are already independently owned.
func NewCounterCoordinator(c CounterCoordinatorConfig) (CounterCoordinator, error) {
	if c.Policy.state == nil || c.Store == nil || c.Clock == nil || c.Timeout <= 0 || c.Timeout > time.Minute || len(c.Keys) == 0 || len(c.Keys) > 4 {
		return CounterCoordinator{}, ErrInvalidPolicy
	}
	// Reflection is limited to rejecting typed nil interfaces; it does not wire
	// dependencies, discover stores or select state ownership.
	v := reflect.ValueOf(c.Store)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if v.IsNil() {
			return CounterCoordinator{}, ErrInvalidPolicy
		}
	}
	for i, key := range c.Keys {
		if key.version == 0 || len(key.secret) < 32 || len(key.secret) > 128 || (i > 0 && c.Keys[i-1].version <= key.version) {
			return CounterCoordinator{}, ErrInvalidPolicy
		}
	}
	return CounterCoordinator{state: &counterCoordinator{policy: c.Policy, store: c.Store, clock: c.Clock, timeout: c.Timeout, keys: slices.Clone(c.Keys)}}, nil
}

// Prepare freezes the exact operation, policy, phase and scoped keyed targets
// without store access. Request time/factor flags are ignored. Only the two
// non-transactional phases execute here; reserve_with_owning_command requires
// the later shared-Work participant and fails closed, never an independent
// mutation. Unsupported/extra dimensions or invalid clocks return zero.
func (c CounterCoordinator) Prepare(scope Context, subject Subject, phase Phase) (CounterCommand, error) {
	a, err := c.admitScope(scope, phase)
	if err != nil {
		return CounterCommand{}, err
	}
	now := c.state.clock()
	if !validTime(now) {
		return CounterCommand{}, ErrInvalidCounterCommand
	}
	return c.prepareAdmitted(scope, subject, phase, a, now)
}

// Intent reconstruction needs the same closed scope admission but must not
// sample the independently configured mutation clock inside a transaction.
func (c CounterCoordinator) admitScope(scope Context, phase Phase) (Admission, error) {
	if c.state == nil {
		return Admission{}, ErrInvalidPolicy
	}
	a, err := c.state.policy.Admit(scope.Operation)
	if err != nil {
		return Admission{}, err
	}
	if a.Preflight != "" || phase != a.Profile.Phase || !scopeID(scope.Tenant) || !scopeID(scope.Attempt) {
		return Admission{}, ErrInvalidCounterCommand
	}
	if phase == ReserveWithCommand {
		return Admission{}, ErrUnsupportedCounterPhase
	}
	return a, nil
}

func (c CounterCoordinator) prepareAdmitted(scope Context, subject Subject, phase Phase, a Admission, now time.Time) (CounterCommand, error) {
	if scope.Operation == oauthProxyForwardAction && c.state.policy.state.oauthProxyForward {
		if _, err := identity.ParsePreAuthTransactionID(subject.Resource); err != nil {
			return CounterCommand{}, ErrInvalidCounterCommand
		}
	}
	discovery := c.state.policy.state.discovery(scope.Operation)
	if (discovery == discoveryAlways || discovery == discoveryWithoutIdentifier && subject.IdentifierDigest == "") && phase == BeforeCredential && a.Profile.Class == Authentication {
		// Discovery precedes verified account resolution. In SSO, even a supplied
		// identifier must not create an account-specific bucket: the owner only
		// routes by domain. counterDimensions rejects dimensions omitted here.
		a.Profile.Dimensions = slices.Clone(discoveryDimensions)
		a.Profile.MaxCounters = len(a.Profile.Dimensions)
	}
	command, err := prepareCounter(scope, subject, phase, a, now, c.state.keys, false)
	if err != nil {
		return CounterCommand{}, err
	}
	command.state.owner = c.state
	return command, nil
}

// discoveryDimensions are the identifier-free dimensions of a discovery
// command, frozen before any account is resolved.
var discoveryDimensions = []Dimension{TenantDimension, NetworkDimension, DeviceDimension}

// discoveryMode says when an operation's counter command carries only the
// discovery dimensions.
type discoveryMode int

const (
	discoveryNever discoveryMode = iota
	discoveryAlways
	discoveryWithoutIdentifier
)

func (p *policyState) discovery(op Action) discoveryMode {
	switch mode := discoveryCapable(op); {
	case mode == discoveryAlways:
		return discoveryAlways
	case mode == discoveryWithoutIdentifier && (p.passkeyDiscovery && passkeyDiscoveryOperation(op) || p.oauthDiscovery && oauthDiscoveryOperation(op)):
		return discoveryWithoutIdentifier
	}
	return discoveryNever
}

// discoveryCapable is the catalog's discovery mode for op, whatever a policy
// enables: SSO discovery always narrows; passkey and OAuth discovery narrow
// without an identifier when their policy flag is set.
func discoveryCapable(op Action) discoveryMode {
	switch {
	case op == ssoDiscoveryAction:
		return discoveryAlways
	case passkeyDiscoveryOperation(op), oauthDiscoveryOperation(op):
		return discoveryWithoutIdentifier
	}
	return discoveryNever
}

func passkeyDiscoveryOperation(op Action) bool {
	return op == "identity.passkey.signin-options" || op == "identity.passkey.signin-verify"
}

func oauthDiscoveryOperation(op Action) bool {
	return op == "identity.oauth.signin-start" || op == "identity.oauth.callback"
}

// proxyForwardDimensions are the dimensions Admit narrows OAuth proxy
// forwarding to when a policy selects it.
var proxyForwardDimensions = []Dimension{TenantDimension, NetworkDimension, ResourceDimension}

// AdmitHistory is Admit for authenticated journal history. SSO discovery
// history outlives the SSO discovery opt-in: restoring it only reinstates
// stricter counters, and refusing it would stall recovery for the whole
// tenant. So SSO discovery is admitted with its Authentication profile
// whether or not this policy enables it now. Every other operation is
// admitted exactly as Admit admits it.
func (p Policy) AdmitHistory(op Action) (Admission, error) {
	if op != ssoDiscoveryAction || p.state == nil || p.state.ssoDiscovery {
		return p.Admit(op)
	}
	enabled := *p.state
	enabled.ssoDiscovery = true
	return Policy{state: &enabled}.Admit(op)
}

// AdmitsHistoryDimensions is AdmitsCounterDimensions for journal history.
// History may outlive the flags that shaped it, so it admits exactly the lists
// this policy could have prepared for op at phase under any flag setting: the
// class's full profile, the discovery set for a discovery-capable operation
// (only that set for SSO discovery, which always narrows, whether or not SSO
// discovery is enabled now), and the proxy set for OAuth proxy forwarding.
// Any other list is refused.
func (p Policy) AdmitsHistoryDimensions(op Action, phase Phase, dims []Dimension) bool {
	if p.state == nil {
		return false
	}
	a, err := p.AdmitHistory(op)
	if err != nil || a.Preflight != "" || phase != a.Profile.Phase || phase == ReserveWithCommand {
		return false
	}
	full := p.state.profiles[a.Profile.Class].Dimensions
	var lists [][]Dimension
	discoverable := phase == BeforeCredential && a.Profile.Class == Authentication
	switch {
	case discoverable && discoveryCapable(op) == discoveryAlways:
		lists = append(lists, discoveryDimensions)
	case discoverable && discoveryCapable(op) == discoveryWithoutIdentifier:
		lists = append(lists, full, discoveryDimensions)
	case op == oauthProxyForwardAction:
		lists = append(lists, full, proxyForwardDimensions)
	default:
		lists = append(lists, full)
	}
	for _, list := range lists {
		if slices.Equal(dims, list) {
			return true
		}
	}
	return false
}

// AdmitsCounterDimensions reports whether dims, in order, are the dimensions a
// counter command this policy prepares for op at phase carries: the admitted
// profile's, or the discovery set for a discovery operation this policy
// enables. A storage owner checking a command or its journal history uses it
// instead of comparing with the admitted profile, which discovery narrows.
func (p Policy) AdmitsCounterDimensions(op Action, phase Phase, dims []Dimension) bool {
	if p.state == nil {
		return false
	}
	a, err := p.Admit(op)
	// No coordinator prepares a ReserveWithCommand counter command.
	if err != nil || a.Preflight != "" || phase != a.Profile.Phase || phase == ReserveWithCommand {
		return false
	}
	mode := discoveryNever
	if phase == BeforeCredential && a.Profile.Class == Authentication {
		mode = p.state.discovery(op)
	}
	switch mode {
	case discoveryAlways:
		return slices.Equal(dims, discoveryDimensions)
	case discoveryWithoutIdentifier:
		return slices.Equal(dims, discoveryDimensions) || slices.Equal(dims, a.Profile.Dimensions)
	case discoveryNever:
		return slices.Equal(dims, a.Profile.Dimensions)
	}
	return false
}

func prepareCounter(scope Context, subject Subject, phase Phase, a Admission, now time.Time, keys []CounterDigestKey, protected bool) (CounterCommand, error) {
	values, err := counterDimensions(subject, scope.Tenant, a.Profile.Dimensions)
	if err != nil {
		return CounterCommand{}, err
	}
	return prepareCounterValues(scope, values, phase, a, now, keys, protected), nil
}

// All values have already been admitted against the exact selected dimensions.
// Keep one digest construction for session and proof-bound protected profiles.
func prepareCounterValues(scope Context, values map[Dimension]string, phase Phase, a Admission, now time.Time, keys []CounterDigestKey, protected bool) CounterCommand {
	b := CounterBinding{Tenant: scope.Tenant, Operation: scope.Operation, Attempt: scope.Attempt, Phase: phase, PolicyVersion: a.PolicyVersion, PreparedAt: now, Window: a.Profile.Window, Limit: a.Profile.Limit}
	keyDomain, commandDomain, prefix := "identity-risk-counter-key-v1", "identity-risk-counter-command-v1", "rv1:"
	if protected {
		keyDomain, commandDomain, prefix = "identity-risk-command-counter-key-v1", "identity-risk-command-counter-command-v1", "rc1:"
	}
	for _, dimension := range a.Profile.Dimensions {
		target := CounterTarget{Dimension: dimension}
		for _, key := range keys {
			digest := counterMAC(key, keyDomain, []string{strconv.FormatUint(uint64(key.version), 10), scope.Tenant, string(scope.Operation), string(dimension), values[dimension]})
			target.Keys = append(target.Keys, CounterKey{Version: key.version, Encoded: prefix + strconv.FormatUint(uint64(key.version), 10) + ":" + base64.RawURLEncoding.EncodeToString(digest)})
		}
		b.Targets = append(b.Targets, target)
	}
	fields := []string{scope.Tenant, string(scope.Operation), scope.Attempt, string(phase), strconv.FormatUint(a.PolicyVersion, 10), strconv.FormatInt(int64(b.Window), 10), strconv.FormatUint(b.Limit, 10)}
	for _, target := range b.Targets {
		fields = append(fields, string(target.Dimension))
		for _, key := range target.Keys {
			fields = append(fields, key.Encoded)
		}
	}
	b.Fingerprint = hex.EncodeToString(counterMAC(keys[0], commandDomain, fields))
	return CounterCommand{state: &counterCommand{binding: b, profile: a.Profile}}
}

func counterDimensions(s Subject, tenant string, dimensions []Dimension) (map[Dimension]string, error) {
	all := map[Dimension]string{TenantDimension: tenant, DeviceDimension: s.Device, IdentifierDimension: s.IdentifierDigest, SubjectDimension: s.User, SessionDimension: s.Session, ActorDimension: s.Actor, ResourceDimension: s.Resource}
	if s.Network != "" {
		if len(s.Network) > 45 {
			return nil, ErrInvalidCounterCommand
		}
		address, err := netip.ParseAddr(s.Network)
		if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return nil, ErrInvalidCounterCommand
		}
		all[NetworkDimension] = address.Unmap().String()
	}
	if slices.Contains(dimensions, SubjectOrNetworkDimension) {
		if (s.User == "") == (s.Network == "") {
			return nil, ErrInvalidCounterCommand
		}
		if s.User != "" {
			all[SubjectOrNetworkDimension] = "subject:" + s.User
			delete(all, SubjectDimension)
		} else {
			all[SubjectOrNetworkDimension] = "network:" + all[NetworkDimension]
			delete(all, NetworkDimension)
		}
	}
	// Check the required set separately: an absent map entry is not an empty
	// optional dimension and must never derive a shared empty-value counter key.
	for _, dimension := range dimensions {
		if !scopeID(all[dimension]) {
			return nil, ErrInvalidCounterCommand
		}
	}
	for dimension, value := range all {
		used := slices.Contains(dimensions, dimension)
		if (!used && value != "") || (used && !scopeID(value)) {
			return nil, ErrInvalidCounterCommand
		}
		if used && dimension == IdentifierDimension {
			if len(value) != 64 {
				return nil, ErrInvalidCounterCommand
			}
			for _, b := range []byte(value) {
				if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
					return nil, ErrInvalidCounterCommand
				}
			}
		}
	}
	return all, nil
}

func counterMAC(key CounterDigestKey, domain string, fields []string) []byte {
	m := hmac.New(sha256.New, key.secret)
	writeCounterField(m, domain)
	for _, field := range fields {
		writeCounterField(m, field)
	}
	return m.Sum(nil)
}
func writeCounterField(m hash.Hash, field string) {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(field)))
	_, _ = m.Write(size[:])
	_, _ = io.WriteString(m, field)
}

// CounterEvaluation retains explicit commit state beside a normalized signal.
// Unknown/noncommit never contain positive facts or fabricated retry-after.
// A committed but cancelled/stale result retains its commit classification,
// with an unavailable signal; this does not erase a known external mutation.
type CounterEvaluation struct {
	Outcome CounterOutcome
	Signal  Signal
	result  CounterResult
}

func (CounterEvaluation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CounterEvaluation(redacted)")
}

// Mutate dispatches the exact prepared command once and consumes only a complete
// attributable post-state. Limit N permits N attempts; count>N yields the fixed
// threshold action. Unknown is unavailable, not retried. Same-command replay
// and rotation/epoch continuity belong to the injected adapter and journal.
// It is not a risk decision, evidence issuance, audit or permission to execute.
func (c CounterCoordinator) Mutate(ctx context.Context, command CounterCommand) (CounterEvaluation, error) {
	if c.state == nil {
		return CounterEvaluation{}, ErrInvalidPolicy
	}
	if ctx == nil || command.state == nil || command.state.commandOwner != nil || command.state.owner != c.state {
		return CounterEvaluation{}, ErrInvalidCounterCommand
	}
	if err := ctx.Err(); err != nil {
		return CounterEvaluation{}, err
	}
	b, p := command.state.binding, command.state.profile
	start := c.state.clock()
	if !validTime(start) || start.Before(b.PreparedAt) || !start.Before(b.PreparedAt.Add(p.EvidenceTTL)) {
		return CounterEvaluation{}, ErrInvalidCounterCommand
	}
	bounded, cancel := context.WithTimeout(ctx, c.state.timeout)
	defer cancel()
	raw, readErr := c.state.store.Mutate(bounded, command)
	now := c.state.clock()
	result := CounterEvaluation{Outcome: CounterUnknown, Signal: Signal{Tenant: b.Tenant, Operation: b.Operation, Attempt: b.Attempt, Name: "velocity", State: SignalUnavailable, Trust: ServerVerified}}
	if raw.state == nil || raw.state.fingerprint != b.Fingerprint {
		return result, nil
	}
	result.Outcome, result.result = raw.state.outcome, raw
	if readErr != nil || result.Outcome != CounterCommitted {
		return result, nil
	}
	// A complete known mutation remains committed even when no positive signal
	// can be used after cancellation, timeout, backward clock or window expiry.
	if bounded.Err() != nil || evaluationTime(now, start, start, c.state.timeout) != nil {
		return result, nil
	}
	exceeded := false
	observed := now
	// Valid snapshots cannot be observed after now; every original observation
	// below therefore supplies a replay-stable cap. A per-call start cap would
	// grow on replay when native TIME follows the first transport start.
	expires := now.Add(p.EvidenceTTL)
	for _, counter := range raw.state.snapshot {
		// Snapshots carry store time (database or Valkey) and now is the
		// application clock: deadlines are judged at the later instant.
		at, ok := judgedAt(now, counter.ObservedAt, counter.WindowStartedAt)
		if !ok || !counter.ObservedAt.Add(p.EvidenceTTL).After(at) || !counter.WindowExpiresAt.After(at) {
			return result, nil
		}
		if counter.ObservedAt.Before(observed) {
			observed = counter.ObservedAt
		}
		if expiry := counter.ObservedAt.Add(p.EvidenceTTL); expiry.Before(expires) {
			expires = expiry
		}
		if counter.WindowExpiresAt.Before(expires) {
			expires = counter.WindowExpiresAt
		}
		if counter.Value > b.Limit {
			exceeded = true
		}
	}
	result.Signal.State, result.Signal.ObservedAt, result.Signal.ExpiresAt = SignalClean, observed, expires
	if exceeded {
		result.Signal.State = SignalDeny
		if p.ThresholdAction == Throttle {
			result.Signal.State, result.Signal.RetryAfter = SignalThrottle, counterRetryAfter(raw.state.snapshot, b.Limit, now, c.state.policy.state.limits.RetryAfterMax)
		}
	}
	return result, nil
}

// Retry metadata belongs to the decision instant, not the original observation.
// Recompute from immutable exceeded windows so later source work and configured
// clipping cannot extend a delay or renew the evidence interval.
func counterRetryAfter(snapshot []Counter, limit uint64, now time.Time, maximum time.Duration) time.Duration {
	remaining := time.Duration(0)
	for _, counter := range snapshot {
		if counter.Value > limit {
			remaining = max(remaining, counter.WindowExpiresAt.Sub(now))
		}
	}
	return min(remaining, maximum)
}
