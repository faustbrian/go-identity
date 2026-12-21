package postgres

import identity "github.com/faustbrian/go-identity"

func proxyPreviewUnlinkAssociationMatches(a proxyPreviewAssociation, s unlinkRevocationScope, r identity.AccountUnlinkReceipt) bool {
	return a.generation != 0 && a.tenant == s.TenantID && a.user == s.UserID && a.account == s.AccountID &&
		a.accountVersion == s.BeforeVersion && a.linkVersion == r.ExpectedSocialLinkVersion && a.linkVersion != 0 &&
		r.AccountID == s.AccountID && r.ExpectedAccountVersion == s.BeforeVersion && r.TombstoneVersion == s.AfterVersion &&
		r.SocialLinkVersion > r.ExpectedSocialLinkVersion && r.SocialLinkVersion == r.ExpectedSocialLinkVersion+1
}
