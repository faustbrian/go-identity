package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Only authenticated provider expiry, tokenless account/session projections and
// original admission custody are retained. The session bearer/CSRF remain with
// this invocation's SessionIssuer preparation; restoration cannot recreate them.
type signinCallbackOutput struct {
	Schema            uint8
	Fields            []identity.FeatureField
	ProviderExpiresAt time.Time
	Admission         signinStoredAdmission
	ReadStarted       time.Time
	TerminalBinding   []byte
	Signup            *signupStoredIdentity `json:",omitempty"`
}

func (p *signinCallbackPhase) outputAAD(generation uint64) (envelope.Context, error) {
	if generation == 0 || p == nil || p.service == nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	f, ok := p.original.Feature()
	if !ok {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Original   identity.FeatureCommandSpec
		Generation uint64
		Profile    [32]byte
	}{f, generation, p.service.profile})
	if err != nil {
		return envelope.Context{}, err
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-signin-callback-output-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *signinCallbackPhase) generate(ctx context.Context, generation uint64, admission risk.AuthenticationAdmission) ([]byte, error) {
	if generation == 0 || p.prepared != (session.PreparedIssuance{}) || p.authenticatedAt.IsZero() {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	s, v := p.service.start, p.flow.binding
	var now time.Time
	if s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return nil, identity.UnavailableError{}
	}
	if err := p.checkBrowser(now.UTC()); err != nil {
		return nil, err
	}
	b := v.Input.Binding
	var verified oauth.ProviderIdentity
	var providerExpiresAt time.Time
	if p.preview != nil {
		verified, providerExpiresAt, err = p.openProxyPreview(ctx)
		if err != nil {
			return nil, err
		}
	} else if p.token != nil {
		// Reached only after acknowledged one-use state reservation, like the
		// exchange below; the nonce and start time are the transaction's own.
		provider, ok := s.tokenVerifier(v.Provider.ID)
		if !ok || !v.Input.TokenMode || !p.request.Callback.Token() || v.OAuth2 != nil || !reflect.DeepEqual(provider.Profile(), v.Provider) {
			return nil, identity.ForbiddenError{}
		}
		verified, err = provider.VerifyTokenCredential(ctx, *p.token, v.Nonce, v.IssuedAt)
		if err != nil {
			// An unproven or malformed token is a definite refusal that closes
			// the one-use transaction, so a token cannot be probed and retried.
			// Only outages and cancellation stay unknown.
			var native *oauth.Error
			if identity.CallerCause(ctx) == nil && errors.As(err, &native) && (native.Kind() == oauth.InvalidProof || native.Kind() == oauth.InvalidInput) {
				return p.sealPreparationRefusal(ctx, generation, preparationRefusalToken)
			}
			return nil, err
		}
		providerExpiresAt = verified.EvidenceExpiresAt()
	} else {
		if v.Input.TokenMode {
			return nil, identity.ForbiddenError{}
		}
		verifierBinding, err := newRPVerifierBinding(string(b.TenantID), v.Provider, b.RecordID, v.StateDigest, b.OperationID)
		if err != nil {
			return nil, err
		}
		verifier, err := s.verifiers.open(ctx, verifierBinding, p.flow.pkce, v.IssuedAt, v.ExpiresAt, now.UTC())
		if err != nil {
			return nil, err
		}
		defer verifier.Destroy()
		if verifier.Challenge() != v.Challenge {
			return nil, identity.ForbiddenError{}
		}
		provider, ok := s.providers.Lookup(v.Provider.ID)
		if !ok || !reflect.DeepEqual(provider.Profile(), v.Provider) || !oauth2ProviderMatches(provider, v.OAuth2, v.OAuth2TokenPolicy) {
			return nil, identity.ForbiddenError{}
		}
		input, ok := p.request.Callback.Input()
		if !ok || p.request.Callback.FormPost() != (v.Provider.ResponseMode == "form_post") {
			return nil, identity.ForbiddenError{}
		}
		// A form_post success carries a front-channel ID token. It is proved
		// here, after acknowledged one-use state reservation and before the
		// code is exchanged; an unproven token closes the transaction.
		var front oauth.ProviderIdentity
		if p.request.Callback.FormPost() {
			formPost, ok := provider.(formPostVerifier)
			if !ok {
				return nil, identity.ForbiddenError{}
			}
			front, err = formPost.VerifyFormPostIDToken(ctx, p.request.Callback, v.Nonce, v.IssuedAt)
			if err != nil {
				var native *oauth.Error
				if identity.CallerCause(ctx) == nil && errors.As(err, &native) && (native.Kind() == oauth.InvalidProof || native.Kind() == oauth.InvalidInput) {
					return p.sealPreparationRefusal(ctx, generation, preparationRefusalFormPost)
				}
				return nil, err
			}
		}
		// Only FeaturePreparationAdmission.Generate reaches this exchange after
		// acknowledged one-use state reservation. No primary Work/lock is retained.
		result, err := provider.Exchange(ctx, input, verifier, protocolNonce(v.Provider, v.Nonce))
		defer result.Tokens.Destroy()
		if err != nil {
			return nil, err
		}
		verified, providerExpiresAt = result.Identity, result.Identity.EvidenceExpiresAt()
		// The exchanged proof must name the same subject the front channel did.
		if p.request.Callback.FormPost() && (front.Subject() == "" || verified.Subject() != front.Subject() || verified.Issuer() != front.Issuer()) {
			return p.sealPreparationRefusal(ctx, generation, preparationRefusalFormPost)
		}
	}
	if verified.ProviderID() != v.Provider.ID || verified.Issuer() != v.Provider.Issuer || verified.Subject() == "" {
		return nil, identity.ForbiddenError{}
	}
	directory, err := s.directory.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: s.config.GlobalAuthorityID, TenantID: b.TenantID})
	if err != nil {
		return nil, err
	}
	if !directory.Enabled || directory.GlobalVersion != v.Input.GlobalVersion || directory.TenantVersion != v.Input.TenantVersion {
		return nil, identity.ForbiddenError{}
	}
	var account kernel.ProviderAccountAdmission
	var signup *kernel.OAuthSignupIntent
	factorVersion, policyVersion := uint64(1), uint64(1)
	if p.service.signup != nil {
		until := minSignupDeadline(providerExpiresAt, v.ExpiresAt, p.flow.loadedAt)
		prospective, err := p.prospectiveSignup(verified, until)
		if err != nil {
			var unverified signupUnverifiedEmailError
			if errors.As(err, &unverified) {
				return p.sealPreparationRefusal(ctx, generation, preparationRefusalSignupEmail)
			}
			return nil, err
		}
		signup, account = &prospective, prospective.Account
	} else {
		account, err = s.directory.GetProviderSigninAccount(ctx, kernel.ProviderSigninAccountQuery{TenantID: b.TenantID, Provider: verified.ProviderID(), Issuer: verified.Issuer(), Subject: verified.Subject()})
		if err != nil {
			return p.refuseAccount(ctx, generation, err)
		}
		// MFA's primary read accepts at most five seconds, independently of the
		// enclosing provider exchange deadline.
		factors, err := mfapg.ReadOAuthSigninFactors(ctx, s.pool, b.TenantID, account.Account.UserID, min(s.config.MaximumDuration, 5*time.Second))
		if err != nil {
			if wire, handled, mfaErr := p.mfaRequired(ctx, generation, account.Account.UserID, err); handled {
				return wire, mfaErr
			}
			return p.refuseAccount(ctx, generation, err)
		}
		policy, err := p.service.policy.Get(ctx, authoritypg.AuthorityScope{TenantID: authorization.TenantID(b.TenantID), SubjectID: authorization.SubjectID(account.Account.UserID), PolicyNamespace: p.service.config.PolicyNamespace})
		if err != nil {
			return nil, err
		}
		factorVersion, policyVersion = factors.Version(), policy.Version
	}
	if s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		return nil, identity.UnavailableError{}
	}
	now = now.UTC()
	if err := p.checkBrowser(now); err != nil {
		return nil, err
	}
	if err := admission.CheckAt(ctx, now); err != nil {
		return nil, err
	}
	until := providerExpiresAt
	if deadline := p.flow.loadedAt.Add(20 * time.Second); deadline.Before(until) {
		until = deadline
	}
	if v.ExpiresAt.Before(until) {
		until = v.ExpiresAt
	}
	// A presented token whose own evidence lapsed during preparation can
	// never be accepted: refuse it definitely so the transaction closes.
	if p.token != nil && !providerExpiresAt.After(now) {
		return p.sealPreparationRefusal(ctx, generation, preparationRefusalToken)
	}
	if !until.After(now) {
		return nil, identity.ForbiddenError{}
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	family, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	authority, err := p.authority(account, factorVersion, policyVersion, string(id), string(family))
	if err != nil {
		return nil, err
	}
	f, _ := p.original.Feature()
	flow, _ := p.flow.original.Bindings()
	// Proof is structural provenance for this verified native provider result,
	// not an opaque caller-issued authentication proof. The original provider
	// configuration version and exact credential generation stay independent.
	proof := auth.Proof{ID: auth.ProofID(f.Binding.CommandID), Tenant: string(b.TenantID), Subject: string(account.Account.UserID), Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: p.service.config.Audience, IssuedAt: now, ExpiresAt: until}
	p.prepared, err = p.issuer.PrepareOAuth(f.Binding, session.SessionSpec{SessionID: string(id), FamilyID: string(family), TenantID: b.TenantID, UserID: account.Account.UserID, Audience: p.service.config.Audience, Version: 1, FamilyVersion: 1, Remember: flow.Binding.Intent.Remember, Authority: authority, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: v.Provider.Version, CredentialID: string(account.Credential.Credential.ID), CredentialVersion: account.Credential.Credential.Version}, IssuedAt: now, LastActivityAt: now})
	if err != nil {
		return nil, err
	}
	record, ok := p.prepared.Session()
	if !ok {
		return nil, identity.UnavailableError{}
	}
	fields, err := sessionpg.OAuthSigninSessionFields(record)
	if err != nil {
		return nil, err
	}
	accountFields, err := kernel.OAuthSigninAccountFields(account)
	if err != nil {
		return nil, err
	}
	fields = append(fields, accountFields...)
	if signup != nil {
		field, err := kernel.OAuthSignupIntentField(*signup)
		if err != nil {
			return nil, err
		}
		fields = append(fields, field)
	}
	var terminal []byte
	if p.preview == nil {
		terminalAAD, err := signinBindingAAD(v, "binding")
		if err != nil {
			return nil, err
		}
		terminalPlain, err := json.Marshal(signinStoredTransaction{Binding: v, State: rpStoredGrant(p.flow.statePlan), ResultFields: fields})
		if err != nil {
			return nil, err
		}
		defer clear(terminalPlain)
		terminal, err = s.seal(ctx, terminalAAD, terminalPlain)
		if err != nil {
			return nil, err
		}
		defer clear(terminal)
	}
	plain, err := json.Marshal(signinCallbackOutput{Schema: 1, Fields: fields, ProviderExpiresAt: providerExpiresAt, Admission: signinStoredAdmission(admission.Prepared()), ReadStarted: p.flow.loadedAt, TerminalBinding: terminal, Signup: storeSignupIdentity(signup)})
	if err != nil || len(plain) > 128<<10 {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	return s.seal(ctx, aad, plain)
}

func (p *signinCallbackPhase) authority(account kernel.ProviderAccountAdmission, factor, policy uint64, id, family string) (session.AuthoritySnapshot, error) {
	q := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: p.service.start.config.GlobalAuthorityID, TenantID: account.Account.TenantID}
	frozen := p.flow.binding.Input
	return oauthSigninAuthority(kernel.DirectoryAuthorityAdmission{Query: q, GlobalVersion: frozen.GlobalVersion, TenantVersion: frozen.TenantVersion}, p.service.config.PolicyNamespace, account, factor, policy, id, family)
}

func oauthSigninAuthority(frozen kernel.DirectoryAuthorityAdmission, namespace string, account kernel.ProviderAccountAdmission, factor, policy uint64, id, family string) (session.AuthoritySnapshot, error) {
	q := frozen.Query
	user := account.Account.UserID
	keys, err := kernel.KernelAuthorityKeys(q, user)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	skeys, err := sessionpg.SessionAuthorityKeys(q.TenantID, user, family, id)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(q.TenantID), SubjectID: authorization.SubjectID(user), PolicyNamespace: namespace}
	key, err := scope.Key()
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	factorKey, err := mfapg.FactorAuthorityKey(q.TenantID, user)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	bind := func(k string, v uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: k, Version: v}
	}
	credential := account.Credential
	return session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind(keys.Global, frozen.GlobalVersion), Tenant: bind(keys.Tenant, frozen.TenantVersion), User: bind(keys.User, credential.UserAuthorityVersion), Identifier: bind(keys.Identifier, credential.IdentifierAuthorityVersion), Credential: bind(keys.Credential, credential.CredentialAuthorityVersion), SessionFamily: bind(skeys.Family, 1), Session: bind(skeys.Session, 1), Authorization: bind(key, policy), Factor: session.OptionalAuthorityBinding{Present: true, Binding: bind(factorKey, factor)}})
}

func (p *signinCallbackPhase) restore(ctx context.Context, generation uint64, wire []byte) (*signinExecution, identity.Command, error) {
	deny := func() (*signinExecution, identity.Command, error) {
		return nil, identity.Command{}, identity.ForbiddenError{}
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, identity.Command{}, err
	}
	plain, err := p.service.start.open(ctx, aad, wire, 192<<10)
	if err != nil {
		return nil, identity.Command{}, err
	}
	defer clear(plain)
	var stored signinCallbackOutput
	if decodeRPOutput(plain, &stored) != nil || stored.Schema != 1 || len(stored.Fields) < 1 || len(stored.Fields) > 128 || !rpUTCTime(stored.ProviderExpiresAt) || !rpUTCTime(stored.ReadStarted) || stored.ReadStarted.Before(p.flow.binding.IssuedAt) {
		return deny()
	}
	for _, field := range stored.Fields {
		if !strings.HasPrefix(field.Name, "session.result.") && !strings.HasPrefix(field.Name, "oauth.signin.account.") && !(p.service.signup != nil && field.Name == "oauth.signup.identity-intent") {
			return deny()
		}
	}
	f, _ := p.original.Feature()
	f.Fields = append(f.Fields, stored.Fields...)
	command, err := identity.NewFeaturePreAuthCommand(f, p.request.FlowCookie)
	if err != nil {
		return deny()
	}
	record, err := sessionpg.OAuthSigninSession(command)
	if err != nil {
		return deny()
	}
	account, err := kernel.OAuthSigninAccount(command)
	if err != nil {
		return deny()
	}
	fields, err := sessionpg.OAuthSigninSessionFields(record)
	if err != nil {
		return deny()
	}
	accountFields, err := kernel.OAuthSigninAccountFields(account)
	if err != nil {
		return deny()
	}
	signup, err := p.restoreSignup(account, stored.Signup)
	if err != nil {
		return deny()
	}
	expectedFields := append(fields, accountFields...)
	if signup != nil {
		field, err := kernel.OAuthSignupIntentField(*signup)
		if err != nil {
			return deny()
		}
		expectedFields = append(expectedFields, field)
	}
	if !sameRPFields(expectedFields, stored.Fields) {
		return deny()
	}
	spec, err := record.Bindings()
	if err != nil {
		return deny()
	}
	v := p.flow.binding
	if account.Account.Provider != v.Provider.ID || account.Account.Issuer != v.Provider.Issuer || account.Account.UserID != spec.UserID || spec.TenantID != p.request.TenantID || spec.Audience != p.service.config.Audience || spec.Authentication.ProofVersion != v.Provider.Version || spec.Authentication.CredentialID != string(account.Credential.Credential.ID) || spec.Authentication.CredentialVersion != account.Credential.Credential.Version {
		return deny()
	}
	proof := spec.Authentication.Proof
	if signup != nil && !signup.ValidUntil.Equal(proof.ExpiresAt) {
		return deny()
	}
	if spec.IssuedAt.Before(stored.ReadStarted) || proof.ExpiresAt.After(stored.ProviderExpiresAt) || proof.ExpiresAt.After(v.ExpiresAt) || proof.ExpiresAt.After(stored.ReadStarted.Add(20*time.Second)) {
		return deny()
	}
	if p.preview != nil {
		// Preview recovery uses only this original command's encrypted native
		// preparation. A later envelope cannot extend or replace its evidence.
		if len(stored.TerminalBinding) != 0 || stored.ProviderExpiresAt.After(p.preview.binding.Evidence.ExpiresAt) {
			return deny()
		}
	} else {
		terminal, err := p.service.start.openSigninTransaction(ctx, v, stored.TerminalBinding)
		if err != nil || !reflect.DeepEqual(terminal.Binding, v) || kernel.CapabilityPlan(terminal.State) != p.flow.statePlan || !sameRPFields(terminal.ResultFields, stored.Fields) {
			return deny()
		}
	}
	flow, err := p.flow.original.Bindings()
	if err != nil {
		return deny()
	}
	remember, err := spec.Remember.Bindings()
	originalRemember, e := flow.Binding.Intent.Remember.Bindings()
	if err != nil || e != nil || remember != originalRemember {
		return deny()
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		return deny()
	}
	authority, err := p.authority(account, vector.Factor.Binding.Version, vector.Authorization.Version, spec.SessionID, spec.FamilyID)
	if err != nil {
		return deny()
	}
	expected, err := authority.Bindings()
	if err != nil || expected != vector {
		return deny()
	}
	scope, subject := p.riskScope()
	admission, err := p.service.start.custody.Restore(ctx, risk.PreparedAuthenticationAdmission(stored.Admission), scope, subject)
	if err != nil {
		return nil, identity.Command{}, err
	}
	if p.prepared != (session.PreparedIssuance{}) {
		original, ok := p.prepared.Session()
		if !ok {
			return deny()
		}
		originalFields, err := sessionpg.OAuthSigninSessionFields(original)
		if err != nil || !sameRPFields(originalFields, fields) {
			return deny()
		}
	}
	return &signinExecution{record: record, account: account, admission: admission, generation: generation, digest: sha256.Sum256(wire), readStarted: stored.ReadStarted, terminalBinding: stored.TerminalBinding, signup: signup}, command, nil
}

// refuseAccount turns a definite account answer into a definite refusal that
// closes the one-use transaction: no linked active account for the verified
// subject (first sign-in without signup), or a user whose MFA factors are not
// known-empty, which this profile never continues into. Read outages and
// cancellation stay unknown and keep the transaction for reconciliation.
func (p *signinCallbackPhase) refuseAccount(ctx context.Context, generation uint64, err error) ([]byte, error) {
	var forbidden identity.ForbiddenError
	if identity.CallerCause(ctx) == nil && errors.As(err, &forbidden) && p.refusalSelected(preparationRefusalAccount) {
		return p.sealPreparationRefusal(ctx, generation, preparationRefusalAccount)
	}
	return nil, err
}

// formPostVerifier proves a form_post success's front-channel ID token.
type formPostVerifier interface {
	VerifyFormPostIDToken(context.Context, oauth.Callback, string, time.Time) (oauth.ProviderIdentity, error)
}
