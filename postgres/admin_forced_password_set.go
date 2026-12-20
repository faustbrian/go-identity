package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// AdminForcedPasswordSetContributor explicitly selects native generation
// enforcement in addition to the unchanged real administrator/target/session
// authority contract. Legacy administrative owners never acquire it by merely
// receiving a true boolean. The marker is the actual password successor, not a
// caller-assigned generation or an independent state transition.
type AdminForcedPasswordSetContributor interface {
	AdminPasswordSetContributor
	AdminForcedPasswordSet(identity.Command) (CredentialReplacementIntent, error)
}

type credentialForcedChangeTransition struct {
	beforeGeneration, afterGeneration     uint64
	beforeCredentialID, afterCredentialID identity.CredentialID
}

func adminForcesPasswordChange(c identity.Command) (bool, error) {
	s, ok := c.AdminPasswordSetFeature()
	if !ok {
		return false, invalidCredentialReplacement()
	}
	found, forced := false, false
	for _, field := range s.Fields {
		if field.Name != "admin.force-change" {
			continue
		}
		v := field.Value
		if found || v.Kind != identity.FeatureBool || v.Text != "" || v.Bytes != nil || v.Uint64 != 0 || v.Int64 != 0 || v.Time != (time.Time{}) {
			return false, invalidCredentialReplacement()
		}
		found, forced = true, v.Bool
	}
	return forced, nil
}

func validateAdminForcedPasswordSet(owner CredentialReplacementContributor, c identity.Command, i CredentialReplacementIntent) error {
	forced, err := adminForcesPasswordChange(c)
	if err != nil || !forced {
		return err
	}
	selected, ok := owner.(AdminForcedPasswordSetContributor)
	if !ok {
		return invalidCredentialReplacement()
	}
	native, err := selected.AdminForcedPasswordSet(c)
	// The forced successor must itself admit a later password replacement;
	// creating MaxUint64 would permanently prevent the required completion.
	if err != nil || native != i || i.Credential.Version >= ^uint64(0)-1 || i.ExpectedUserVersion >= ^uint64(0)-1 || i.ExpectedAuthorityVersion >= ^uint64(0)-1 {
		return invalidCredentialReplacement()
	}
	return nil
}
