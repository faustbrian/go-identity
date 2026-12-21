package magiclinkpostgres

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// WithOriginalRequestProfiles returns an immutable copy retaining one to sixteen
// explicitly selected original request owners for authenticated refusal metadata.
// Every owner must share this service's exact primary, session storage, issuer,
// audience, deployment and policy namespace. Duplicate/current/zero profiles deny.
// Retained owners and their borrowed resources must outlive concurrent calls.
// Construction performs no I/O and cannot extend capability or browser lifetime.
//
// This does not restore old signup, callback, risk or session permission. Current
// callbacks and current result-access authorization remain mandatory. A live
// prospective link from a retained profile can only return SignupDisabledError
// after its original browser, committed journal and complete signed/encrypted
// scope are authenticated, and only while current signup is disabled. Other live
// retired profiles deny; authenticated expiry remains credential-free metadata.
// No retained owner can issue a request, consume a link or create a session here.
func (s *ConsumeService) WithOriginalRequestProfiles(originals ...*RequestService) (*ConsumeService, error) {
	if s == nil || s.request == nil || s.request.pool == nil || s.request.config == nil || s.originalRequests != nil || len(originals) == 0 || len(originals) > 16 {
		return nil, invalid()
	}
	current := s.request.config()
	owned := make(map[[32]byte]*RequestService, len(originals))
	for _, original := range originals {
		if original == nil || original.pool != s.request.pool || original.config == nil || original.configuration == ([32]byte{}) || original.configuration == s.request.configuration {
			return nil, invalid()
		}
		previous := original.config()
		if previous.Session != current.Session || previous.IssuerURL != current.IssuerURL || previous.Issuer.Audience != current.Issuer.Audience || previous.GlobalAuthorityID != current.GlobalAuthorityID || previous.PolicyID != current.PolicyID {
			return nil, invalid()
		}
		if _, duplicate := owned[original.configuration]; duplicate {
			return nil, invalid()
		}
		owned[original.configuration] = original
	}
	out := *s
	out.originalRequests = owned
	return &out, nil
}

// Call only with payload from the issuer's authenticated live/expired origin.
// Exact configuration selection alone authenticates no grant or browser.
func (s *ConsumeService) originalRequestForPayload(payload capability.Payload) (*RequestService, error) {
	if s == nil || s.request == nil {
		return nil, identity.ForbiddenError{}
	}
	encoded := payload.Caveats["magiclink.profile"]
	if len(encoded) != 64 {
		return nil, identity.ForbiddenError{}
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || hex.EncodeToString(decoded) != encoded {
		return nil, identity.ForbiddenError{}
	}
	var profile [32]byte
	copy(profile[:], decoded)
	if profile == ([32]byte{}) {
		return nil, identity.ForbiddenError{}
	}
	if profile == s.request.configuration {
		return s.request, nil
	}
	if original := s.originalRequests[profile]; original != nil {
		return original, nil
	}
	return nil, identity.ForbiddenError{}
}

func (s *ConsumeService) checkOriginalCallbackProfile(ctx context.Context, r magiclink.ConsumeRequest, grant capability.Grant, origin identity.CommandID, superseded bool) error {
	payload := grant.Payload()
	original, err := s.originalRequestForPayload(payload)
	if err != nil || original == s.request {
		return err
	}
	if s.request.config().Signup != nil || original.config().Signup == nil || payload.Caveats["magiclink.prospective"] != "1" {
		return identity.ForbiddenError{}
	}
	if err := s.admitConsumeQuery(ctx, r); err != nil {
		return err
	}
	flow, err := sessionpg.ReadPreAuth(ctx, s.request.pool.Raw(), s.request.config().Session, r.TenantID, r.PreAuthID)
	if err != nil {
		return err
	}
	input := magiclink.RequestRequest{TenantID: r.TenantID, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Origin: r.Origin, Callback: r.Callback}
	if err := original.admitFlow(input, flow, time.Now().UTC()); err != nil {
		return err
	}
	if _, err := original.readProspectiveOrigin(ctx, r, flow, grant, origin); err != nil {
		return err
	}
	if superseded {
		return magiclink.SupersededError{}
	}
	return magiclink.SignupDisabledError{}
}
