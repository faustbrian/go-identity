package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func phoneSignupSessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.verify", SchemaID: "identity.phone.verify.signup.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// PhoneSignupSessionFields maps the complete prospective phone-OTP session for
// the closed signup-on-verification profile. The native owner must include all
// fields before fingerprinting alongside original signup and pre-auth custody.
// This structural projection grants no creation, verification or issuance power.
func PhoneSignupSessionFields(record session.Session) ([]identity.FeatureField, error) {
	metadata, err := record.OTPAuthentication().Bindings()
	if err != nil || metadata.IdentifierKind != identity.IdentifierPhone {
		return nil, session.ErrInvalidSessionCommand
	}
	return OTPSigninSessionFields(record)
}

// PhoneSignupSession decodes only the exact anonymous signup branch of the
// original identity.phone.verify operation. The final session user remains in
// its own fields; neither signin nor enrollment verification can select this
// decoder. Missing/unknown session fields deny. Other fields belong to the
// native phone owner and must be exhaustively validated before execution.
func PhoneSignupSession(command identity.Command) (session.Session, error) {
	feature, ok := command.Feature()
	if !ok || feature.Operation != phoneSignupSessionOperation() {
		return session.Session{}, session.ErrInvalidSessionCommand
	}
	values := make(map[string]identity.FeatureValue)
	for _, field := range feature.Fields {
		if name, owned := strings.CutPrefix(field.Name, otpSessionPrefix); owned {
			values[name] = field.Value
		}
	}
	record, err := sessionRecordFromFields(feature.Binding, values, true)
	if err != nil {
		return session.Session{}, err
	}
	metadata, err := record.OTPAuthentication().Bindings()
	if err != nil || metadata.IdentifierKind != identity.IdentifierPhone {
		return session.Session{}, session.ErrInvalidSessionCommand
	}
	return record, nil
}
