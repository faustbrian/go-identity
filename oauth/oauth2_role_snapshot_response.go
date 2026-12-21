package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"
)

// Only exchangeUserInfo calls this projection after the existing same-origin
// HTTPS bearer response and status/media checks. It parses that one bounded
// response for both the stable subject and selected claims; there is no public
// raw-response evidence constructor or second resource request.
func (p *OAuth2UserInfoProvider) projectUserInfoIdentity(ctx context.Context, data []byte, observation, expires time.Time) (ProviderIdentity, error) {
	c := p.config
	if int64(len(data)) > c.MaxResponseBytes || !utf8.Valid(data) {
		return ProviderIdentity{}, failure(Unknown, ctx)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	budget := 0
	value, err := readJSON(d, 0, &budget)
	if err != nil {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	if _, err = d.Token(); err != io.EOF {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	fields, ok := value.(map[string]any)
	if !ok {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	subject, ok := oauth2UserInfoSubject(fields[p.profile.Details.SubjectClaim], p.profile.Details.SubjectEncoding)
	if !ok {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	var projection *oauth2ClaimProjection
	if len(p.claimNames) > 0 {
		var valid bool
		projection, valid = projectOAuth2UserInfoClaims(fields, p.claimNames)
		if !valid {
			return ProviderIdentity{}, failure(InvalidProof, ctx)
		}
	}
	until := observation.Add(p.profile.Details.ProofLifetime)
	if !expires.IsZero() && expires.Before(until) {
		until = expires
	}
	now := c.Clock.Now()
	if now.Before(observation) || !until.After(now) {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	identity := ProviderIdentity{provider: c.ID, issuer: c.Issuer, subject: subject, evidenceExpiresAt: until.UTC(), oauth2Claims: projection}
	if p.roleSnapshot.Enabled() {
		evidence, valid := p.projectRoleSnapshot(fields, identity, observation, until)
		if !valid || evidence.ValidateAt(now) != nil {
			return ProviderIdentity{}, failure(InvalidProof, ctx)
		}
		identity.oauth2RoleSnapshot = evidence
		identity.evidenceExpiresAt = evidence.spec.ValidUntil
	}
	return identity, nil
}
