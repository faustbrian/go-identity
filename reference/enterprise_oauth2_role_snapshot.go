package reference

import ssopg "github.com/faustbrian/go-sso/postgres"

func enterpriseOAuth2HasRoleSnapshotHistory(c *EnterpriseOAuth2Configuration) bool {
	return c != nil && (c.RoleSnapshot != nil || c.RetainRoleSnapshotHistory)
}

func composeEnterpriseOAuth2RoleSnapshot(mapping *ssopg.StaticOAuth2RoleSnapshotMapping, original *ssopg.ProviderOAuth2LoginCompletionService) (*ssopg.ProviderOAuth2LoginCompletionService, error) {
	if mapping == nil {
		return original, nil
	}
	return original.WithRoleSnapshot([]ssopg.StaticOAuth2RoleSnapshotMapping{*mapping})
}
