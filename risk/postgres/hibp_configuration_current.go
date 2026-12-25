package postgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
)

// HIBPCurrentConfiguration is an immutable native current-state observation,
// not a bearer grant, retained proof, configuration request or database lease.
// Only CurrentConfiguration issues it after current service policy/epoch and
// primary profile admission. Each provider access must obtain a fresh value.
type HIBPCurrentConfiguration struct {
	owner                                 *HIBPConfigurationChangeExecutor
	binding                               hibp.ConfigurationBinding
	version, generation, authorityVersion uint64
	globalVersion, tenantVersion          uint64
}

// Valid reports an issued observation, not its continued currentness.
func (s HIBPCurrentConfiguration) Valid() bool {
	return s.owner != nil && s.binding.Valid() && s.version > 0 && s.generation > 0 && s.authorityVersion > 0 && s.globalVersion > 0 && s.tenantVersion > 0
}

// GlobalAuthorityVersion is the kernel directory's deployment epoch observed
// with this configuration. A change between before/after IO reads denies.
func (s HIBPCurrentConfiguration) GlobalAuthorityVersion() uint64 { return s.globalVersion }

// TenantAuthorityVersion is the enabled tenant's directory version observed
// with this configuration. Disable and restore each advance it, so a restore
// never revives an observation taken before the tenant was disabled.
func (s HIBPCurrentConfiguration) TenantAuthorityVersion() uint64 { return s.tenantVersion }

// Binding is the exact actual immutable Client configuration selected natively.
func (s HIBPCurrentConfiguration) Binding() hibp.ConfigurationBinding { return s.binding }

// Version is the observed aggregate revision, including intervening cache reset.
func (s HIBPCurrentConfiguration) Version() uint64 { return s.version }

// Generation is the native configuration generation, never a local cache epoch.
func (s HIBPCurrentConfiguration) Generation() uint64 { return s.generation }

// AuthorityVersion is the freshly read service epoch for before/after IO fences.
func (s HIBPCurrentConfiguration) AuthorityVersion() uint64 { return s.authorityVersion }

// TenantID returns the exact provisioned scope, or empty for a zero value.
func (s HIBPCurrentConfiguration) TenantID() identity.TenantID {
	if s.owner == nil {
		return ""
	}
	return s.owner.authority.config.Profile.TenantID
}

// ProfileID returns the opaque provisioned profile, not a provider locator.
func (s HIBPCurrentConfiguration) ProfileID() identity.SubjectID {
	if s.owner == nil {
		return ""
	}
	return s.owner.authority.config.Profile.ProfileID
}

// ClientGeneration maps only the trusted constructor's exact concrete pair to
// expected native generations. This pure metadata cannot authorize provider or
// cache access; consumers must obtain current primary custody before/after IO.
func (e *HIBPConfigurationChangeExecutor) ClientGeneration(binding hibp.ConfigurationBinding) (identity.TenantID, identity.SubjectID, uint64, error) {
	if e == nil || e.authority == nil || !binding.Valid() {
		return "", "", 0, risk.ErrInvalidPolicy
	}
	a := e.authority.config
	if binding == a.Current {
		return a.Profile.TenantID, a.Profile.ProfileID, a.ConfigurationGeneration, nil
	}
	if binding == a.Next {
		return a.Profile.TenantID, a.Profile.ProfileID, a.ConfigurationGeneration + 1, nil
	}
	return "", "", 0, risk.ErrInvalidPolicy
}

func (e *HIBPConfigurationChangeExecutor) authorizeCurrentConfiguration(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	dc := e.caller.Clone()
	now := e.policy.Clock.Now()
	if now.IsZero() {
		return identity.UnavailableError{}
	}
	dc.Request.Environment.Time = now.UTC()
	if dc.Request.Resource.Attributes == nil {
		dc.Request.Resource.Attributes = make(authorization.Attributes)
	}
	// This read has no command to recover. Never fabricate command IDs or retain
	// historical receipt authority to admit current concrete provider access.
	for key := range dc.Request.Resource.Attributes {
		if strings.HasPrefix(string(key), "identity.command.") {
			delete(dc.Request.Resource.Attributes, key)
		}
	}
	dc.Request.Resource.Attributes["identity.hibp.configuration.read"] = authorization.BoolValue(true)
	if len(dc.Request.Resource.Attributes) > 128 {
		return identity.ForbiddenError{}
	}
	decision, err := e.policy.Authorization.Decide(ctx, dc)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(e.authority.config.Profile.PolicyVersion) {
		return identity.ForbiddenError{}
	}
	return nil
}

// CurrentConfiguration performs bounded current service authorization and
// epoch/primary reads for exactly the selected opaque profile. Missing enrollment,
// unknown generations, foreign concrete bindings and unavailable state deny.
// The profile tenant must be present and enabled in the kernel directory; a
// missing or disabled tenant returns Forbidden before any provider access.
// It invokes no provider/cache callback and allocates no command/event identity.
// The same selected backend service controls this opt-in read and mutation;
// this is not password acceptance or an end-user authorization grant.
func (e *HIBPConfigurationChangeExecutor) CurrentConfiguration(ctx context.Context) (HIBPCurrentConfiguration, error) {
	if ctx == nil || e == nil || e.coordinator == nil {
		return HIBPCurrentConfiguration{}, risk.ErrInvalidEvidenceExecution
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	if err := e.authorizeCurrentConfiguration(ctx); err != nil {
		return HIBPCurrentConfiguration{}, err
	}
	actor, err := e.actor.Get(ctx, e.actorScope())
	if err != nil {
		return HIBPCurrentConfiguration{}, err
	}
	directory, err := e.directory.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: e.global, TenantID: e.authority.config.Profile.TenantID})
	if err != nil {
		return HIBPCurrentConfiguration{}, err
	}
	if !directory.Enabled {
		return HIBPCurrentConfiguration{}, identity.ForbiddenError{}
	}
	state, err := e.currentState(ctx)
	if err != nil {
		return HIBPCurrentConfiguration{}, err
	}
	if !state.enrolled {
		return HIBPCurrentConfiguration{}, risk.ErrEvidenceUnavailable
	}
	a := e.authority.config
	var binding hibp.ConfigurationBinding
	if state.generation == a.ConfigurationGeneration && state.version == a.Current.Version() && state.settings == a.Current.Digest() {
		binding = a.Current
	} else if state.generation == a.ConfigurationGeneration+1 && state.version == a.Next.Version() && state.settings == a.Next.Digest() {
		binding = a.Next
	} else {
		return HIBPCurrentConfiguration{}, risk.ErrInvalidEvidenceExecution
	}
	if err := ctx.Err(); err != nil {
		return HIBPCurrentConfiguration{}, err
	}
	return HIBPCurrentConfiguration{owner: e, binding: binding, version: state.revision, generation: state.generation, authorityVersion: actor.Version, globalVersion: directory.GlobalVersion, tenantVersion: directory.TenantVersion}, nil
}
