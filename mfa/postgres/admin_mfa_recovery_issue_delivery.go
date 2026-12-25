package mfapostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Invocation-only trusted composition. The endpoint must be an exact member of
// the deployment callback allowlist; the renderer separately pins URL origins.
// Nothing here is selected from an administrative request or bearer.
type adminMFARecoveryIssueDeliveryPreparation struct {
	issuer           *issuerpg.Issuer
	codec            *issuerpg.IssuancePreparationCodec
	profile          mfa.AdminMFARecoveryCapabilityProfile
	owner            *deliverypg.Contributor
	renderer         *delivery.TemplateRenderer
	resolver         *capability.KeySet
	endpoint         string
	allowedEndpoints []string
	template         string
	templateVersion  uint32
	providerVersion  uint64
	locales          []string
	scopeKey         [32]byte
	timeout          time.Duration
}

// Both opaque native preparations and encrypted checkpoints belong to the same
// first generation. There is deliberately no bearer, address or rendered body.
type adminMFARecoveryIssueDelivery struct {
	issuance                   issuerpg.PreparedIssuance
	delivery                   deliverypg.PreparedDelivery
	issuanceWire, deliveryWire []byte
}

func (adminMFARecoveryIssueDelivery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.adminMFARecoveryIssueDelivery(redacted)"))
}
func (adminMFARecoveryIssueDelivery) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.adminMFARecoveryIssueDelivery(redacted)")
}
func (adminMFARecoveryIssueDelivery) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (adminMFARecoveryIssueDelivery) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

// prepareAdminMFARecoveryIssueDelivery is only a pre-transaction custody seam.
// The native owner must already own acknowledged first-generation reservation,
// original independent approval, committed-reset lookup and current recipient
// selection. It must journal both checkpoints, then recheck those authorities
// and stage both native preparations in the sole protected Work. This function
// cannot prove any prerequisite, invalidate a predecessor, commit or dispatch.
// Recovery must restore the original checkpoints, never call this to reissue.
func prepareAdminMFARecoveryIssueDelivery(ctx context.Context, b identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent, original mfa.AdminMFARecoveryCapabilitySpec, recipient kernel.RecipientRecord, generation uint64, c adminMFARecoveryIssueDeliveryPreparation) (out adminMFARecoveryIssueDelivery, err error) {
	defer func() {
		if recover() != nil {
			err = invalidAuthority()
		}
		if ctx != nil {
			if cause := identity.CallerCause(ctx); cause != nil {
				err = cause
			}
		}
		if err != nil {
			// Dispose only unpublished proof custody; checkpointed custody is
			// already terminal and cannot disclose again.
			//glippy:ignore context/no-background -- cancellation cleanup must drain unpublished custody; this synchronous no-op performs no I/O and must survive caller cancellation.
			_ = out.issuance.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { return nil })
			clear(out.issuanceWire)
			clear(out.deliveryWire)
			out = adminMFARecoveryIssueDelivery{}
		}
	}()
	if ctx == nil || generation == 0 || c.issuer == nil || c.codec == nil || c.owner == nil || c.renderer == nil || c.resolver == nil || c.scopeKey == ([32]byte{}) || c.templateVersion == 0 || c.providerVersion == 0 || c.template == "" || len(c.template) > 128 || len(c.locales) == 0 || len(c.locales) > 16 || c.timeout <= 0 || c.timeout > 5*time.Second {
		return out, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return out, err
	}
	if !adminMFARecoveryIssueDeliveryScope(b, intent, original, recipient) {
		return out, invalidAuthority()
	}
	endpoint, err := adminMFARecoveryIssueCallback(c.endpoint, c.allowedEndpoints)
	if err != nil {
		return out, err
	}
	payload, err := c.profile.PreparePayload(original)
	if err != nil {
		return out, invalidAuthority()
	}
	work, stop := context.WithTimeout(ctx, c.timeout)
	defer stop()
	out.issuance, err = c.issuer.PrepareAdminMFARecoveryIssue(work, b, payload)
	if err != nil {
		return out, err
	}
	plan, err := out.issuance.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return out, invalidAuthority()
	}
	original.CapabilityID = plan.Grants[0].CapabilityID
	out.issuanceWire, err = c.codec.CheckpointPreparation(work, out.issuance, generation, func(ctx context.Context, index uint16, token []byte) error {
		if index != 0 || len(out.deliveryWire) != 0 {
			return invalidAuthority()
		}
		now := time.Now().UTC()
		grant, err := capability.Verify(ctx, string(token), c.resolver, capability.VerifyOptions{Issuer: payload.Issuer, Now: now, Limits: capability.DefaultLimits()})
		if err != nil || c.profile.Authorize(grant, original, now) != nil {
			return invalidAuthority()
		}
		// Match the existing renderer's fixed URL-variable bound before
		// encoding; the final check also covers percent-encoding expansion.
		if len(token) > 2048-len(c.endpoint)-7 {
			return invalidAuthority()
		}
		query := endpoint.Query()
		query.Set("token", string(token))
		endpoint.RawQuery = query.Encode()
		link := endpoint.String()
		if len(link) > 2048 {
			return invalidAuthority()
		}
		frame, err := json.Marshal(struct {
			Binding identity.CommandBinding
			Payload capability.Payload
			Address string
		}{b, grant.Payload(), recipient.Identifier.CanonicalValue})
		if err != nil {
			return invalidAuthority()
		}
		defer clear(frame)
		mac := hmac.New(sha256.New, c.scopeKey[:])
		_, _ = mac.Write([]byte("identity-admin-mfa-recovery-issue-recipient-v1\x00"))
		_, _ = mac.Write(frame)
		channel := delivery.ChannelEmail
		if original.IdentifierKind == identity.IdentifierPhone {
			channel = delivery.ChannelSMS
		}
		selected := delivery.Recipient{Channel: channel, Address: recipient.Identifier.CanonicalValue, ScopeDigest: hex.EncodeToString(mac.Sum(nil))}
		message := delivery.Message{Purpose: b.OperationID, Channel: channel, Recipient: selected, TemplateID: c.template, TemplateVersion: uint64(c.templateVersion), LocaleChain: slices.Clone(c.locales), Variables: []delivery.TemplateVariable{{Name: "link", Kind: "url", URLValue: link, Sensitive: true}}}
		rendered, err := c.renderer.Render(ctx, message)
		if err != nil {
			return invalidAuthority()
		}
		out.delivery, err = c.owner.Prepare(ctx, b, []deliverypg.IntentInput{{EffectIndex: 0, Purpose: b.OperationID, SubjectID: string(b.UserID), TemplateID: c.template, TemplateVersion: c.templateVersion, ProviderConfigVersion: c.providerVersion, ExpiresAt: original.ExpiresAt, Recipient: selected, Rendered: rendered}})
		if err != nil {
			return invalidAuthority()
		}
		out.deliveryWire, err = c.owner.CheckpointPreparation(ctx, out.delivery, generation)
		return err
	})
	if cause := identity.CallerCause(work); cause != nil {
		return out, cause
	}
	if err != nil || len(out.issuanceWire) == 0 || len(out.deliveryWire) == 0 {
		return out, invalidAuthority()
	}
	return out, nil
}

func adminMFARecoveryIssueDeliveryScope(b identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent, o mfa.AdminMFARecoveryCapabilitySpec, r kernel.RecipientRecord) bool {
	if b.ValidateFor(adminMFARecoveryIssueActorOperation()) != nil || intent.Validate() != nil || o.CapabilityID != "" || r.Validate() != nil || r.Suppressed {
		return false
	}
	s := intent.Spec()
	return b.TenantID == s.TenantID && b.UserID == s.UserID && b.ActorID == s.AdministratorID && b.ActorKind == authorization.SubjectUser && b.RecordID == string(s.UserID) && b.CommandID == o.IssueCommandID &&
		o.TenantID == s.TenantID && o.UserID == s.UserID && o.ResetCommandID == s.ResetCommandID && o.ResetFactorAuthorityVersion == s.ResetFactorAuthorityVersion && o.ResetCascadeID == s.ResetCascadeID && o.ResetCascadeGeneration == s.ResetCascadeGeneration &&
		o.IdentifierKind == s.IdentifierKind && o.IdentifierID == s.IdentifierID && o.IdentifierVersion == s.IdentifierVersion && o.VerificationVersion == s.VerificationVersion &&
		r.Query.TenantID == s.TenantID && r.Query.UserID == s.UserID && r.Query.Kind == s.IdentifierKind && r.Query.Eligibility == kernel.RecipientVerified && r.User.ID == s.UserID && r.Identifier.ID == s.IdentifierID && r.Identifier.Version == s.IdentifierVersion && r.Verification.Version == s.VerificationVersion &&
		o.UserAuthorityVersion == r.UserAuthorityVersion && o.IdentifierAuthorityVersion == r.IdentifierAuthorityVersion && o.CredentialAuthorityVersion == r.CredentialAuthorityVersion
}

func adminMFARecoveryIssueCallback(endpoint string, allowed []string) (*url.URL, error) {
	if len(endpoint) == 0 || len(endpoint) > 2048 || len(allowed) == 0 || len(allowed) > 16 || !slices.Contains(allowed, endpoint) || strings.ContainsRune(endpoint, '#') {
		return nil, invalidAuthority()
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawFragment != "" {
		return nil, invalidAuthority()
	}
	query, err := url.ParseQuery(u.RawQuery)
	if _, reserved := query["token"]; err != nil || reserved {
		return nil, invalidAuthority()
	}
	return u, nil
}
