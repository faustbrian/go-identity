package reference

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseSAMLJITConfiguration selects ordinary-member provisioning only
// for the original SP-initiated callback. Address and Directory use the tenant's
// existing normalization, comparison and retained identifier-key policy. The
// graph supplies exact installed provider/mapping and membership limits; signed
// claims cannot select a policy, organization or role.
type EnterpriseSAMLJITConfiguration struct {
	Address       email.AddressParser
	Directory     kernel.SSOSAMLJITDomainConfig
	PolicyVersion uint64
}

// Format redacts mailbox comparison and retained identifier-key custody.
func (EnterpriseSAMLJITConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.EnterpriseSAMLJITConfiguration(redacted)")
}

// MarshalJSON refuses implicit export of directory configuration and keys.
func (EnterpriseSAMLJITConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses implicit text export of directory configuration and keys.
func (EnterpriseSAMLJITConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func composeEnterpriseSAMLJIT(jit *EnterpriseSAMLJITConfiguration, original *ssopg.ProviderSAMLLoginCompletionService, membership organization.Config, profile ssopg.StaticSAMLLoginProfile, skew time.Duration) (*ssopg.ProviderSAMLLoginCompletionService, error) {
	if jit == nil {
		return original, nil
	}
	return original.WithJIT(ssopg.ProviderSAMLLoginJITConfig{Address: jit.Address, Directory: jit.Directory, ClockSkew: skew,
		Profiles: []ssopg.StaticSAMLJITPolicy{{OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID,
			Version: jit.PolicyVersion, MappingVersion: profile.MappingVersion, MembershipVersion: membership.PolicyVersion,
			MaximumMembers: membership.MaximumMembers, MaximumPerUser: membership.MaximumPerUser}},
	})
}
