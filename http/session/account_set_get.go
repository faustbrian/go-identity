package sessionhttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// GetAccountSetSelection selects an exact HTTPS origin and the primary
// container reader. The callback never authenticates members and must not
// return cached selection or extend the original absolute expiry. A missing
// marker leaves ordinary reads unchanged; a present marker fixes the only
// allowed original cookie slot and disables ordinary and guest fallback.
type GetAccountSetSelection struct {
	Origin        identityhttp.Origin
	Audience      string
	BootstrapKey  session.DigestKey
	ReadContainer func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error)
}

type accountSetGetProfile struct {
	origin, audience string
	codec            *AccountSetBrowserCookieCodec
	decoder          *identityhttp.RequestDecoder
	read             func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error)
}

type accountSetGetRequest struct {
	profile    *accountSetGetProfile
	scope      session.SessionSetScope
	credential session.SessionSetCredential
	expires    time.Time
	slot       uint8
}

func newAccountSetGetProfile(c GetAccountSetSelection, decoder *identityhttp.RequestDecoder) (*accountSetGetProfile, error) {
	if c.ReadContainer == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	codec, err := NewAccountSetBrowserCookieCodec(c.BootstrapKey)
	if err != nil {
		return nil, err
	}
	if err := codec.validateScope(session.SessionSetScope{TenantID: "configuration", Origin: string(c.Origin), Audience: c.Audience}); err != nil {
		return nil, err
	}
	return &accountSetGetProfile{origin: string(c.Origin), audience: c.Audience, codec: codec, decoder: decoder, read: c.ReadContainer}, nil
}

func (p *accountSetGetProfile) decode(r *http.Request, facts identityhttp.NetworkFacts) (*accountSetGetRequest, error) {
	scope := session.SessionSetScope{TenantID: facts.TenantID(), Origin: facts.Origin(), Audience: p.audience}
	marker, found, err := p.codec.Read(r, scope)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	if !found {
		return nil, nil
	}
	scope.ContainerID = marker.ContainerID
	return &accountSetGetRequest{profile: p, scope: scope, credential: marker.Credential}, nil
}

func authenticateAccountSetGet(c GetConfig, r *http.Request, state GetState) (GetState, error) {
	in := state.accountSet
	set, expires, err := in.profile.read(r.Context(), in.scope, in.credential)
	if errors.Is(err, session.ErrSessionSetForbidden) {
		return authenticateSession(c, r, state)
	}
	if err != nil || r.Context().Err() != nil {
		return state, identityhttp.ErrUnavailable
	}
	spec, err := set.Bindings()
	if err != nil || spec.Scope() != in.scope || spec.Version == 0 {
		return state, identityhttp.ErrUnavailable
	}
	if !accountSetCurrent(c.Now(), expires) || spec.ActiveSessionID == "" {
		return authenticateSession(c, r, state)
	}
	var selected session.SessionSetMember
	for _, candidate := range spec.Members {
		if spec.ActiveSessionID == candidate.SessionID {
			selected = candidate
			break
		}
	}
	if selected.Slot == 0 {
		return state, identityhttp.ErrUnavailable
	}
	state.credential, state.present, err = readAccountSetSlotCookie(in.profile.decoder, r, selected.Slot)
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	in.expires = expires
	in.slot = selected.Slot
	state, err = authenticateSession(c, r, state)
	if err != nil || !state.result.Authenticated {
		return state, err
	}
	member, err := state.result.Session.Bindings()
	if err != nil || member.SessionID != selected.SessionID || member.UserID != selected.UserID || member.FamilyID != selected.FamilyID ||
		member.TenantID != in.scope.TenantID || member.Audience != in.scope.Audience || !state.validAuthenticatedReadAt(c.Now()) {
		return GetState{}, identityhttp.ErrUnavailable
	}
	return state, nil
}

func (s GetState) validAuthenticatedReadAt(now time.Time) bool {
	return s.result.ValidateAt(now) == nil && (s.accountSet == nil || accountSetCurrent(now, s.accountSet.expires))
}
