package reference_test

import (
	"fmt"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func ExampleEnterpriseOAuth2Configuration_roleSnapshot() {
	snapshot, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
		EndpointContractID: "enterprise-complete-role-response-v1", SnapshotClaim: "role_snapshot_at", MaximumAge: 20 * time.Second,
	})
	if err != nil {
		panic(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: "https://identity.example",
		SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified, RoleSnapshot: snapshot})
	if err != nil {
		panic(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		panic(err)
	}
	// This fragment selects a complete existing graph's installed provider.
	// Its proof/mapping and fixed custom-role IDs must match that deployment.
	selected := reference.EnterpriseOAuth2Configuration{Profile: ssopg.StaticOAuth2LoginProfile{
		OrganizationID: "enterprise", ProviderID: "enterprise-oauth2", MappingVersion: 1}}
	selected.RoleSnapshot = &ssopg.StaticOAuth2RoleSnapshotMapping{OrganizationID: selected.Profile.OrganizationID,
		ProviderID: selected.Profile.ProviderID, Mapping: mapping, IdentityProof: proof,
		Rules: []ssopg.StaticOAuth2RoleRule{{ClaimName: "document_reader", RoleID: "document-reader"}}}
	fmt.Println(selected.RoleSnapshot)
	selected.RoleSnapshot, selected.RetainRoleSnapshotHistory = nil, true
	fmt.Println("writer disabled:", selected.RoleSnapshot == nil, "retain installed history:", selected.RetainRoleSnapshotHistory)
	// Output:
	// postgres.StaticOAuth2RoleSnapshotMapping(redacted)
	// writer disabled: true retain installed history: true
}
