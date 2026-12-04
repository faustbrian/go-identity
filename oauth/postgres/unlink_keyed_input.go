package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Only encrypted request-key custody contains this projection. No raw bearer,
// synchronizer, initiating key or provider/password credential is retained.
type keyedUnlinkInput struct {
	Schema         uint8
	Binding        rpStoredBinding
	Change         identity.AccountUnlinkChange
	FactorVersion  uint64
	CounterKeys    []uint32
	CSRFCommitment [32]byte
	Network        string
	Deadline       time.Time
	Intent         []identity.FeatureField
}

func (keyedUnlinkInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.keyedUnlinkInput(redacted)"))
}

func (s *UnlinkService) keyedUnlinkIntent(r KeyedUnlinkRequest, revokeProvider bool) (identity.RequestIntent, error) {
	if r.validateScope(s.config.Query.PolicyVersion) != nil || revokeProvider && s.revocation == nil {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "oauth_unlink_request"}
	}
	var selectedProfile []byte
	if revokeProvider {
		selectedProfile = s.revocation.profile[:]
	}
	// The transport locator resolves to this exact committed record. Bind all
	// its metadata so changing the password record cannot assume the same key.
	frame, err := json.Marshal(struct {
		Tenant            identity.TenantID
		User              identity.UserID
		Account           identity.AccountID
		Version           uint64
		Proof             auth.ReauthenticationProof
		RevokeProvider    bool   `json:",omitempty"`
		RevocationProfile []byte `json:",omitempty"`
	}{r.TenantID, r.UserID, r.AccountID, r.ExpectedVersion, r.Primary, revokeProvider, selectedProfile})
	if err != nil || len(frame) > 16<<10 {
		clear(frame)
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "oauth_unlink_intent"}
	}
	defer clear(frame)
	key := s.link.config().IntentKey
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-oauth-unlink-key-input-v1\x00"))
	_, _ = mac.Write(frame)
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(s.link.profile[:])}},
		{Name: "input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}},
	})
}

func (s *UnlinkService) keyedUnlinkCSRF(r KeyedUnlinkRequest) ([32]byte, error) {
	state, err := r.CSRF.Digest(s.link.intentCSRF, session.CSRFBinding{TenantID: r.TenantID, SessionID: "oauth-unlink-intent-v1", SessionVersion: 1})
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	binding, err := state.Bindings()
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return binding.Digest, nil
}

func (p *keyedUnlinkPhase) aad(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s, r := p.service, p.request
	feature := kernel.FeatureRegistration{Contributor: (&rpUnlinkPhase{}).Descriptor(), Operation: identity.FeatureOperation{
		Owner: "identity", OperationID: accountUnlinkOperation, SchemaID: "identity-account-unlink-key", SchemaVersion: 1,
	}}
	if k.Namespace != s.link.requestKey.Namespace || k.Feature != feature || k.Scope.Method != "POST" || k.Scope.RouteID != accountUnlinkOperation ||
		k.Scope.TenantID != r.TenantID || k.Scope.ActorID != identity.ActorID(r.UserID) || k.Scope.ActorKind != authorization.SubjectUser ||
		k.PolicyVersion != s.config.Query.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(k.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Key     rpStoredKey
		Profile [32]byte
	}{rpStoredKey(k), s.link.profile})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-unlink-key-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// PrepareRequestKey is used only by the exact enlisted unlink owner. The
// existing request-key transaction owns retention; no second journal is made.
func (p *rpUnlinkPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	if p == nil || p.keyed == nil {
		return nil, identity.ForbiddenError{}
	}
	wire, err := p.keyed.prepare(ctx, k, intent)
	if err != nil {
		p.keyed.rejection = err
	}
	return wire, err
}

func (p *keyedUnlinkPhase) prepare(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	aad, err := p.aad(k)
	if err != nil {
		return nil, err
	}
	s, r := p.service, p.request
	current, err := s.authenticateKeyedUnlink(ctx, r)
	if err != nil {
		return nil, err
	}
	currentBinding, err := current.Bindings()
	if err != nil || currentBinding.SessionID != r.Primary.SessionID || currentBinding.Version != r.Primary.SessionVersion {
		return nil, identity.ForbiddenError{}
	}
	state, err := s.link.directory.GetAccountUnlinkState(ctx, identity.AccountUnlinkQuery{TenantID: r.TenantID, UserID: r.UserID, AccountID: r.AccountID})
	if err != nil {
		return nil, err
	}
	factors, err := mfapg.ReadOAuthUnlinkFactors(ctx, s.link.pool, r.TenantID, r.UserID, s.link.config().Session.Repository.MaximumDuration)
	if err != nil {
		return nil, err
	}
	if state.AccountID != r.AccountID {
		return nil, identity.ForbiddenError{}
	}
	found := false
	for _, account := range state.Access.Accounts {
		if account.ID == r.AccountID {
			found = true
			if account.Version != r.ExpectedVersion {
				return nil, identity.ConflictError{}
			}
		}
	}
	if !found {
		return nil, identity.ForbiddenError{}
	}
	csrf, err := s.keyedUnlinkCSRF(r)
	if err != nil {
		return nil, err
	}
	b := s.bindUnlinkRevocationProfile(s.binding(k.Admission.CommandID, r.TenantID, r.UserID, r.AccountID, r.ActorScope, ""), p.revokeProvider)
	change := identity.AccountUnlinkChange{TenantID: r.TenantID, UserID: r.UserID, AccountID: r.AccountID,
		ExpectedUserVersion: state.Access.User.Version, ExpectedAccountVersion: r.ExpectedVersion,
		ExpectedSocialLinkVersion: state.SocialLinkVersion, ExpectedCredentialVersion: state.CredentialVersion}
	preparation := identity.AccountUnlinkPreparationCommand{Binding: b, Change: change, SessionID: r.Primary.SessionID,
		SessionVersion: r.Primary.SessionVersion, Primary: r.Primary, FactorAuthorityVersion: factors.Version(), CSRFCommitment: csrf, RevokeProvider: p.revokeProvider}
	original, _, err := s.link.counters.PrepareAccountUnlinkPreparationCounters(preparation, r.Session,
		risk.Subject{User: string(r.UserID), Session: r.Primary.SessionID, Network: r.Network}, r.Primary.Proof.IssuedAt.UTC())
	if err != nil {
		return nil, err
	}
	// Metadata capture is not authority: the password owner independently
	// verifies the actual signed source and current browser before retaining it.
	primary, err := s.primary.Prepare(ctx, original, r.ActorScope, r.CSRF)
	if err != nil {
		return nil, err
	}
	if _, err := primary.RemainingPassword(ctx); err != nil {
		return nil, err
	}
	deadline, err := primary.Deadline()
	if err != nil {
		return nil, err
	}
	spec, _, ok := original.AccountUnlinkPreparationInput()
	fields, valid := intent.Fields()
	if !ok || !valid {
		return nil, identity.ForbiddenError{}
	}
	input := keyedUnlinkInput{Schema: 1, Binding: rpStoredBinding(b), Change: change, FactorVersion: factors.Version(), CounterKeys: spec.Counters.KeyVersions,
		CSRFCommitment: csrf, Network: r.Network, Deadline: deadline.UTC(), Intent: fields}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > 64<<10 {
		return nil, identity.UnavailableError{}
	}
	return s.link.sealRP(ctx, aad, plain)
}

func (p *keyedUnlinkPhase) open(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (keyedUnlinkInput, error) {
	aad, err := p.aad(k)
	if err != nil {
		return keyedUnlinkInput{}, err
	}
	plain, err := p.service.link.openRP(ctx, aad, wire, 64<<10)
	defer clear(plain)
	if err != nil {
		return keyedUnlinkInput{}, err
	}
	var input keyedUnlinkInput
	if decodeRPOutput(plain, &input) != nil {
		return keyedUnlinkInput{}, identity.ForbiddenError{}
	}
	r := p.request
	want := p.service.bindUnlinkRevocationProfile(p.service.binding(k.Admission.CommandID, r.TenantID, r.UserID, r.AccountID, r.ActorScope, ""), p.revokeProvider)
	change := input.Change
	if input.Schema != 1 || identity.CommandBinding(input.Binding) != want || change.TenantID != r.TenantID || change.UserID != r.UserID ||
		change.AccountID != r.AccountID || change.ExpectedAccountVersion != r.ExpectedVersion || !keyedUnlinkVersion(change.ExpectedUserVersion) ||
		!keyedUnlinkVersion(change.ExpectedSocialLinkVersion) || !keyedUnlinkVersion(change.ExpectedCredentialVersion) || input.FactorVersion == 0 ||
		input.CSRFCommitment == ([32]byte{}) || !rpUTCTime(input.Deadline) || input.Deadline.After(r.Primary.Proof.ExpiresAt) ||
		len(input.CounterKeys) == 0 || len(input.CounterKeys) > 4 {
		return keyedUnlinkInput{}, identity.ForbiddenError{}
	}
	for index, version := range input.CounterKeys {
		if version == 0 || index > 0 && version >= input.CounterKeys[index-1] {
			return keyedUnlinkInput{}, identity.ForbiddenError{}
		}
	}
	current, err := p.service.keyedUnlinkIntent(r, p.revokeProvider)
	if err != nil {
		return keyedUnlinkInput{}, err
	}
	fields, _ := current.Fields()
	if !sameRPFields(fields, input.Intent) {
		return keyedUnlinkInput{}, identity.ConflictError{}
	}
	return input, nil
}

func keyedUnlinkVersion(version uint64) bool { return version != 0 && version != ^uint64(0) }
