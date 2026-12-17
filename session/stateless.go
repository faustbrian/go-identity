package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// StatelessSessionUse selects the guarantee the application needs. No zero
// default or stronger guarantee is accepted by the stateless codec.
type StatelessSessionUse uint8

// StatelessCompatibilityRead admits only local, read-only compatibility use.
// It cannot satisfy current bans, impersonation, immediate revocation,
// active-account switching, sensitive actions or shared-issuer authority.
const StatelessCompatibilityRead StatelessSessionUse = 1

// StatelessSessionKey selects dedicated Ed25519 verification and AES-256
// wrapping credentials. Use operator-generated, independent keys; a key ID
// must not be reassigned to different material. The constructor copies keys.
type StatelessSessionKey struct {
	ID              string
	VerificationKey ed25519.PublicKey
	WrappingKey     [32]byte
}

func (StatelessSessionKey) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }
func (StatelessSessionKey) LogValue() slog.Value       { return slog.StringValue("[REDACTED]") }
func (StatelessSessionKey) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// StatelessSessionConfig explicitly selects the offline compatibility profile.
// Issuers supply a primary source with the same audience, a signing key and
// its retained key ID. Verifier-only deployments omit all three. Keep only
// intended verification pairs, including prior uncompromised keys during a
// rotation. The cookie name must be dedicated to this profile. Clock is trusted,
// nonblocking and concurrency-safe; synchronize clocks across deployments.
// MaximumAge is 2s..15m; MaximumCookieBytes is 512..3800 including attributes.
type StatelessSessionConfig struct {
	Use                           StatelessSessionUse
	Issuer, Environment, Audience string
	Clock                         IssuerClock
	Cookie                        CookiePolicy
	MaximumAge                    time.Duration
	MaximumCookieBytes            int
	Keys                          []StatelessSessionKey
	SigningKeyID                  string
	SigningKey                    ed25519.PrivateKey
	Source                        *SessionService
}

func (StatelessSessionConfig) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }
func (StatelessSessionConfig) LogValue() slog.Value       { return slog.StringValue("[REDACTED]") }
func (StatelessSessionConfig) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// StatelessSessionScope selects an exact local snapshot entry. It must not be
// treated as user input or emitted to diagnostics.
type StatelessSessionScope struct {
	TenantID            identity.TenantID
	UserID              identity.UserID
	FamilyID, SessionID string
}

func (StatelessSessionScope) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }

// StatelessSessionView is historical compatibility metadata, never a GetResult,
// current authority, or proof usable by other session operations. Read it only
// for the request that verified the cookie; do not cache it for future decisions.
type StatelessSessionView struct {
	Scope                                    StatelessSessionScope
	Version, FamilyVersion                   uint64
	Remember                                 RememberChoice
	Authentication                           AuthenticationKind
	AuthenticatedAt, SessionStart, ExpiresAt time.Time
	ActiveOrganizationID                     string
}

func (StatelessSessionView) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }
func (StatelessSessionView) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// StatelessAuthorityLookup reads only a preloaded trusted local authority
// snapshot, not an external store, network or request field. It receives the
// authenticated exact tenant/user/family/session and returns zero for missing or
// locally invalid authority. Advance or remove entries when new authority is
// available; a disconnected verifier knows only its snapshot and hard expiry.
type StatelessAuthorityLookup func(StatelessSessionScope) AuthoritySnapshot

// StatelessSessionCodec issues and verifies a dedicated signed and encrypted
// compatibility cookie. It owns no session store, network or background work.
// It never falls back to opaque tokens, or turns a cookie into current evidence.
type StatelessSessionCodec struct {
	config StatelessSessionConfig
	public map[string]ed25519.PublicKey
	crypto *envelope.Service
}

func (*StatelessSessionCodec) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }
func (*StatelessSessionCodec) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// NewStatelessSessionCodec freezes one explicit, bounded key and cookie policy.
func NewStatelessSessionCodec(c StatelessSessionConfig) (*StatelessSessionCodec, error) {
	// CookiePolicy requires one whole second after sealing; reserve an extra
	// second so a minimally configured persistent profile has time to seal.
	if c.Use != StatelessCompatibilityRead || c.Cookie.name == "" || c.MaximumAge < 2*time.Second || c.MaximumAge > 15*time.Minute || c.MaximumCookieBytes < 512 || c.MaximumCookieBytes > 3800 {
		return nil, ErrInvalidPolicy
	}
	if !authorityKey(c.Issuer, 256) || !authorityKey(c.Environment, 128) || !authorityKey(c.Audience, 256) || issuerNil(c.Clock) || len(c.Keys) == 0 || len(c.Keys) > 32 {
		return nil, ErrInvalidInput
	}
	public := make(map[string]ed25519.PublicKey, len(c.Keys))
	wrapping := make(map[string][]byte, len(c.Keys))
	for _, key := range c.Keys {
		if !statelessKeyID(key.ID) || public[key.ID] != nil || len(key.VerificationKey) != ed25519.PublicKeySize || key.WrappingKey == ([32]byte{}) {
			return nil, ErrInvalidInput
		}
		public[key.ID] = bytes.Clone(key.VerificationKey)
		wrapping[key.ID] = key.WrappingKey[:]
	}
	if c.Source != nil {
		if !c.Source.Configured() || c.Source.config.Audience != c.Audience || !statelessSignerMatches(c.SigningKey, public[c.SigningKeyID]) {
			return nil, ErrInvalidInput
		}
		c.SigningKey = bytes.Clone(c.SigningKey)
	} else if c.SigningKeyID != "" || len(c.SigningKey) != 0 {
		return nil, ErrInvalidInput
	}
	provider, err := keyring.New(wrapping)
	if err != nil {
		return nil, ErrInvalidInput
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		return nil, ErrInvalidInput
	}
	c.Keys = nil
	return &StatelessSessionCodec{config: c, public: public, crypto: crypto}, nil
}

// StatelessSessionCookie retains one redacted signed, encrypted credential.
// Use HeaderValue only at the HTTP delivery boundary, never for diagnostics.
type StatelessSessionCookie struct{ header string }

// HeaderValue returns the original Set-Cookie value without renewing expiry.
func (c StatelessSessionCookie) HeaderValue() (string, error) {
	if c.header == "" {
		return "", ErrInvalidInput
	}
	return c.header, nil
}

func (StatelessSessionCookie) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }
func (StatelessSessionCookie) LogValue() slog.Value       { return slog.StringValue("[REDACTED]") }
func (StatelessSessionCookie) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// IssueCookie requires one fresh primary admission of the original browser
// credential. It preserves original authentication, idle/absolute expiry,
// remember choice and authority. The separate offline expiry is anchored to
// that admission and never reuses or extends its current-authority evidence.
// A caller must enforce the ordinary origin/CSRF policy at its issuance route.
func (c *StatelessSessionCodec) IssueCookie(ctx context.Context, request GetRequest) (out StatelessSessionCookie, err error) {
	defer func() {
		if recover() != nil {
			out, err = StatelessSessionCookie{}, ErrUnavailable
		}
	}()
	if c == nil || c.config.Source == nil || ctx == nil || request.Credential.Kind() != CredentialCookie {
		return out, ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, c.config.Source.config.MaximumDuration)
	defer cancel()
	admission, err := c.config.Source.Get(ctx, request)
	if err != nil {
		return out, err
	}
	now := c.config.Clock.Now()
	if admission.ValidateAt(now) != nil {
		return out, ErrUnauthenticated
	}
	spec, _ := admission.Session.Bindings()
	if spec.Authentication.Kind == AuthenticationAnonymous {
		return out, ErrUnauthenticated
	}
	view, err := c.offlineView(admission, spec, now)
	if err != nil {
		return out, err
	}
	digest, err := statelessAuthorityDigest(spec.Authority)
	if err != nil {
		return out, ErrUnavailable
	}
	claims := statelessRecord{View: statelessWireView(view), BoundAt: admission.validity.acceptedAt, AuthorityDigest: digest}
	wire, err := c.seal(ctx, request.TenantID, claims)
	if err != nil {
		return out, err
	}
	finished := c.config.Clock.Now()
	if ctx.Err() != nil {
		return out, sessionReadFailure(ctx)
	}
	if finished.Before(now) || admission.ValidateAt(finished) != nil {
		return out, ErrUnauthenticated
	}
	cookie, err := c.config.Cookie.Attributes(spec.Remember, finished, view.ExpiresAt)
	if err != nil {
		return out, err
	}
	cookie.Value = wire
	header := cookie.String()
	if len(header) > c.config.MaximumCookieBytes {
		return out, ErrInvalidInput
	}
	return StatelessSessionCookie{header: header}, nil
}

func (c *StatelessSessionCodec) offlineView(admission GetResult, spec SessionSpec, now time.Time) (StatelessSessionView, error) {
	lifetime, err := admission.Session.lifetimeAcrossClocks(now)
	if err != nil {
		return StatelessSessionView{}, ErrUnauthenticated
	}
	expires := admission.validity.acceptedAt.Add(c.config.MaximumAge)
	if lifetime.ExpiresAt.Before(expires) {
		expires = lifetime.ExpiresAt
	}
	bindings, _ := spec.Authority.Bindings()
	return StatelessSessionView{
		Scope:   StatelessSessionScope{TenantID: spec.TenantID, UserID: spec.UserID, FamilyID: spec.FamilyID, SessionID: spec.SessionID},
		Version: spec.Version, FamilyVersion: spec.FamilyVersion, Remember: spec.Remember.Choice(), Authentication: spec.Authentication.Kind,
		AuthenticatedAt: admission.Session.authenticatedAt().UTC(), SessionStart: spec.IssuedAt.UTC(), ExpiresAt: expires.UTC(),
		ActiveOrganizationID: bindings.ActiveOrganizationID,
	}, nil
}

// Verify authenticates exactly one configured cookie value offline, never using
// an opaque credential, network refresh or caller-provided identity. Pass all
// values of the configured name so duplicates fail closed. Load the snapshot
// via a trusted bounded local lookup; a stale vector cannot prove current
// authority. Verification never extends expiry or issues a replacement cookie.
func (c *StatelessSessionCodec) Verify(ctx context.Context, tenant identity.TenantID, values []string, local StatelessAuthorityLookup) (out StatelessSessionView, err error) {
	defer func() {
		if recover() != nil {
			out, err = StatelessSessionView{}, ErrUnavailable
		}
	}()
	if c == nil || c.crypto == nil || ctx == nil || local == nil || !authorityKey(string(tenant), 128) {
		return out, ErrInvalidInput
	}
	if ctx.Err() != nil {
		return out, sessionReadFailure(ctx)
	}
	if len(values) != 1 || len(values[0]) > c.config.MaximumCookieBytes {
		return out, ErrUnauthenticated
	}
	started := c.config.Clock.Now()
	if !validTime(started) {
		return out, ErrUnavailable
	}
	claims, err := c.open(ctx, tenant, values[0])
	if err != nil {
		return out, err
	}
	view := StatelessSessionView(claims.View)
	if !claims.validAt(tenant, started, c.config.MaximumAge) {
		return out, ErrUnauthenticated
	}
	digest, err := statelessAuthorityDigest(local(view.Scope))
	if err != nil || digest != claims.AuthorityDigest {
		return out, ErrUnauthenticated
	}
	finished := c.config.Clock.Now()
	if ctx.Err() != nil {
		return out, sessionReadFailure(ctx)
	}
	if !validTime(finished) || finished.Before(started) {
		return out, ErrUnavailable
	}
	if !finished.Before(view.ExpiresAt) {
		return out, ErrUnauthenticated
	}
	return view, nil
}

// An authority binding is an equality commitment, not a second version vector.
// Keep the full exact scoped snapshot in its existing owner, including optional
// organization, factor and passkey dimensions when they apply.
func statelessAuthorityDigest(snapshot AuthoritySnapshot) ([sha256.Size]byte, error) {
	bindings, err := snapshot.Bindings()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	projection, err := json.Marshal(bindings)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer clear(projection)
	return sha256.Sum256(projection), nil
}

type statelessWireView StatelessSessionView

type statelessRecord struct {
	View            statelessWireView
	BoundAt         time.Time
	AuthorityDigest [sha256.Size]byte
}

func (r statelessRecord) validAt(tenant identity.TenantID, now time.Time, maximumAge time.Duration) bool {
	v := r.View
	if v.Scope.TenantID != tenant || !authorityKey(string(v.Scope.UserID), 128) || !authorityKey(v.Scope.FamilyID, 128) || !authorityKey(v.Scope.SessionID, 128) || v.Version == 0 || v.FamilyVersion == 0 || !explicit(v.Remember) {
		return false
	}
	switch v.Authentication {
	case AuthenticationVerified, AuthenticationOTP, AuthenticationMagicLink:
	default:
		return false
	}
	if !validTime(r.BoundAt) || !validTime(v.ExpiresAt) || r.BoundAt.After(now) || v.ExpiresAt.After(r.BoundAt.Add(maximumAge)) {
		return false
	}
	return statelessStampsValidAt(v.AuthenticatedAt, v.SessionStart, r.BoundAt, now, v.ExpiresAt)
}

// statelessStampsValidAt orders a view's stamps across clocks. SessionStart
// (IssuedAt) can come from the database clock and AuthenticatedAt from either
// clock, while BoundAt and now come from the application clock. Each order is
// judged with identity.DeadlineInstant, so a stamp may lead the later clock by
// at most identity.MaximumStampLead, and expiry is judged at the later of now
// and the stamps.
func statelessStampsValidAt(authenticatedAt, sessionStart, boundAt, now, expiresAt time.Time) bool {
	if _, err := lifetimeInstant(sessionStart, authenticatedAt); err != nil {
		return false
	}
	if _, err := lifetimeInstant(boundAt, sessionStart, authenticatedAt); err != nil {
		return false
	}
	at, err := lifetimeInstant(now, sessionStart, authenticatedAt)
	return err == nil && at.Before(expiresAt)
}

func (c *StatelessSessionCodec) context(tenant identity.TenantID, id string) (envelope.Context, error) {
	return envelope.NewContext(map[string]string{
		"purpose": "golib.session.stateless-compatibility.v1", "issuer": c.config.Issuer, "environment": c.config.Environment,
		"audience": c.config.Audience, "tenant": string(tenant), "cookie": c.config.Cookie.name, "kid": id,
	})
}

func statelessSignatureInput(aad envelope.Context, ciphertext []byte) []byte {
	data := aad.AdditionalData()
	input := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	input = append(input, data...)
	return append(input, ciphertext...)
}

var statelessEncoding = base64.RawURLEncoding.Strict()

func (c *StatelessSessionCodec) seal(ctx context.Context, tenant identity.TenantID, claims statelessRecord) (string, error) {
	aad, err := c.context(tenant, c.config.SigningKeyID)
	if err != nil {
		return "", ErrInvalidInput
	}
	plain, err := json.Marshal(claims)
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(plain)
	encrypted, err := c.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.config.SigningKeyID, Context: aad})
	if err != nil {
		return "", cacheCryptoError(ctx, err)
	}
	ciphertext, err := encrypted.MarshalBinary()
	if err != nil {
		return "", ErrUnavailable
	}
	signature := ed25519.Sign(c.config.SigningKey, statelessSignatureInput(aad, ciphertext))
	return c.config.SigningKeyID + "." + statelessEncoding.EncodeToString(ciphertext) + "." + statelessEncoding.EncodeToString(signature), nil
}

func (c *StatelessSessionCodec) open(ctx context.Context, tenant identity.TenantID, wire string) (statelessRecord, error) {
	id, rest, ok := strings.Cut(wire, ".")
	ciphertextWire, signatureWire, signed := strings.Cut(rest, ".")
	key := c.public[id]
	if !ok || !signed || key == nil || len(signatureWire) != statelessEncoding.EncodedLen(ed25519.SignatureSize) {
		return statelessRecord{}, ErrUnauthenticated
	}
	ciphertext, err := statelessEncoding.DecodeString(ciphertextWire)
	if err != nil || statelessEncoding.EncodeToString(ciphertext) != ciphertextWire {
		return statelessRecord{}, ErrUnauthenticated
	}
	signature, err := statelessEncoding.DecodeString(signatureWire)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return statelessRecord{}, ErrUnauthenticated
	}
	aad, err := c.context(tenant, id)
	if err != nil || !ed25519.Verify(key, statelessSignatureInput(aad, ciphertext), signature) {
		return statelessRecord{}, ErrUnauthenticated
	}
	encrypted, err := envelope.ParseEnvelope(ciphertext)
	if err != nil || encrypted.KeyReference() != id {
		return statelessRecord{}, ErrUnauthenticated
	}
	plaintext, err := c.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: encrypted, Context: aad})
	if err != nil {
		if ctx.Err() != nil {
			return statelessRecord{}, sessionReadFailure(ctx)
		}
		return statelessRecord{}, ErrUnauthenticated
	}
	defer clear(plaintext)
	var claims statelessRecord
	if err = json.Unmarshal(plaintext, &claims); err != nil {
		return statelessRecord{}, ErrUnauthenticated
	}
	canonical, err := json.Marshal(claims)
	defer clear(canonical)
	if err != nil || !bytes.Equal(plaintext, canonical) {
		return statelessRecord{}, ErrUnauthenticated
	}
	return claims, nil
}

func statelessSignerMatches(signer ed25519.PrivateKey, verification ed25519.PublicKey) bool {
	if len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer[ed25519.SeedSize:], verification) {
		return false
	}
	derived := ed25519.NewKeyFromSeed(signer[:ed25519.SeedSize])
	defer clear(derived)
	return bytes.Equal(signer, derived)
}

func statelessKeyID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		b := id[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}
