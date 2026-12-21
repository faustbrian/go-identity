package magiclinkpostgres

import (
	"context"
	"time"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Called only after original-flow query policy admits the caller. The capability
// owner supplies sealed historical expiry, never a Grant. Current browser
// custody and complete original request scope must still agree before the sole
// expired outcome. Nothing enters preparation, possession authorization or a
// consuming transaction; supersession and all binding failures stay forbidden.
func (s *ConsumeService) classifyExpiredOriginal(ctx context.Context, r magiclink.ConsumeRequest, origin issuerpg.MagicLinkExpiredOrigin) error {
	c := s.request.config()
	payload := origin.Payload()
	original, err := s.originalRequestForPayload(payload)
	if err != nil {
		return err
	}
	flow, err := sessionpg.ReadPreAuth(ctx, s.request.pool.Raw(), c.Session, r.TenantID, r.PreAuthID)
	if err != nil {
		return err
	}
	if err = original.admitFlow(magiclink.RequestRequest{TenantID: r.TenantID, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Origin: r.Origin, Callback: r.Callback}, flow, time.Now().UTC()); err != nil {
		return err
	}
	now := time.Now().UTC()
	if origin.OriginalCommandID() == "" || origin.ReplayKeyVersion() == 0 || origin.EnvelopeDigest() == ([32]byte{}) || now.Before(payload.ExpiresAt) || !payload.ExpiresAt.After(payload.IssuedAt) {
		return identity.ForbiddenError{}
	}
	recipient, err := s.request.directory.ResolveRecipient(ctx, kernel.RecipientQuery{TenantID: r.TenantID, Kind: identity.IdentifierEmail, CanonicalValue: payload.Caveats["magiclink.canonical-email"], Eligibility: kernel.RecipientVerified})
	if err != nil {
		return err
	}
	if payload.Caveats["magiclink.prospective"] == "1" {
		if !recipient.Suppressed {
			return identity.ForbiddenError{}
		}
		p := &requestPhase{service: original, flow: flow, request: magiclink.RequestRequest{Intent: magiclink.SignupIfAllowed, Callback: r.Callback}}
		if _, err = p.readProspectiveOriginal(ctx, r, payload, origin.OriginalCommandID()); err != nil {
			return err
		}
	} else if _, err = original.validateConsumptionPayload(r, flow, payload, origin.OriginalCommandID(), recipient); err != nil {
		return err
	}
	if origin.Superseded() {
		return identity.ForbiddenError{}
	}
	return magiclink.ExpiredError{}
}
