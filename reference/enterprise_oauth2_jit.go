package reference

import (
	"fmt"
	"io"

	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseOAuth2JITConfiguration selects an explicit ordinary-member
// first-login policy using the tenant's existing mailbox comparison and
// identifier retirement settings. The graph supplies the exact installed
// provider/mapping and organization policy/capacity; claims select none of them.
// Selection uses the existing OAuth2 callback and creates no separate route.
type EnterpriseOAuth2JITConfiguration struct {
	Address       email.AddressParser
	Directory     kernel.SSOOAuth2JITDomainConfig
	PolicyVersion uint64
}

// Format redacts mailbox comparison and retained identifier-key custody.
func (EnterpriseOAuth2JITConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.EnterpriseOAuth2JITConfiguration(redacted)")
}

// MarshalJSON refuses implicit export of directory configuration and keys.
func (EnterpriseOAuth2JITConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses implicit export of directory configuration and keys.
func (EnterpriseOAuth2JITConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func composeEnterpriseOAuth2JIT(jit *EnterpriseOAuth2JITConfiguration, original *ssopg.ProviderOAuth2LoginCompletionService, membership organization.Config, profile ssopg.StaticOAuth2LoginProfile) (*ssopg.ProviderOAuth2LoginCompletionService, error) {
	if jit == nil {
		return original, nil
	}
	return original.WithJIT(ssopg.ProviderOAuth2LoginJITConfig{Address: jit.Address, Directory: jit.Directory,
		Profiles: []ssopg.StaticOAuth2JITPolicy{{OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID,
			Version: jit.PolicyVersion, MappingVersion: profile.MappingVersion, MembershipVersion: membership.PolicyVersion,
			MaximumMembers: membership.MaximumMembers, MaximumPerUser: membership.MaximumPerUser}},
	})
}
