package passkeyhttp

import (
	"net/http"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
	webauthn "github.com/faustbrian/go-webauthn"
)

// NewFeature contributes only explicitly selected operation groups and their
// concrete wire contracts. Nil groups expose no route or metadata. Construction
// performs no native IO and returns no partial selection on error. Dependencies
// remain borrowed and must outlive concurrent requests. Base HTTP imports no
// concrete passkey integration; pass this feature to its selected router.
func NewFeature(c FeatureConfig) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(c, nil)
}

// NewFeatureWithMiddleware binds trusted hooks to the same real owner phases.
// Hooks cannot replace original browser input, extend owner validity or acquire
// credential response custody. This non-streaming JSON profile buffers bounded
// responses until all synchronous hooks return; no goroutine owns delivery.
func NewFeatureWithMiddleware(c FeatureConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if c.RegistrationAttestation != webauthn.NoneAttestation && c.RegistrationAttestation != webauthn.PackedSelfAttestation {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if c.RegistrationAttestation != webauthn.NoneAttestation && c.Registration == nil && c.SessionEnrollment == nil && c.Signup == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if !validRegistrationAlgorithms(c.RegistrationAlgorithms) || c.RegistrationAlgorithms != nil && c.Registration == nil && c.SessionEnrollment == nil && c.Signup == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	c.RegistrationAlgorithms = slices.Clone(c.RegistrationAlgorithms)
	if c.Update != nil && c.SessionUpdate != nil || c.Registration != nil && c.SessionEnrollment != nil || c.Delete != nil && c.SessionDeletion != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var ops []identityhttp.OperationDescriptor
	add := func(name string, h http.Handler, err error) error {
		if err != nil {
			return err
		}
		csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		switch name {
		case "register-options", "register-verify":
			if c.Registration != nil || c.SessionEnrollment != nil {
				mode := identityhttp.CSRFSessionState
				if c.Signup != nil {
					mode = identityhttp.CSRFVariantOriginSessionState
				}
				csrf = identityhttp.CSRFPolicy{Mode: mode, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			}
		case "update", "delete":
			csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		case "list":
			csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "passkey", OperationID: "identity.passkey." + name, Handler: h, CSRF: csrf, MaximumSerializedBytes: 300000})
		if err != nil {
			return err
		}
		op.Wire = passkeyWire(c, name)
		ops = append(ops, op)
		return nil
	}
	if c.Registration != nil || c.SessionEnrollment != nil || c.Signup != nil {
		for _, complete := range []bool{false, true} {
			name := "register-options"
			if complete {
				name = "register-verify"
			}
			h, err := selectedRegistrationHandler(c, middleware, complete)
			if err := add(name, h, err); err != nil {
				return identityhttp.Feature{}, err
			}
		}
	}
	if c.Signin != nil {
		h, err := NewSigninOptionsHandlerWithMiddleware(*c.Signin, middleware)
		if err := add("signin-options", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
		h, err = NewSigninVerifyHandlerWithMiddleware(*c.Signin, middleware)
		if err := add("signin-verify", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	if c.Inventory != nil {
		h, err := NewListHandlerWithMiddleware(*c.Inventory, middleware)
		if err := add("list", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	if c.Update != nil {
		h, err := NewUpdateHandlerWithMiddleware(*c.Update, middleware)
		if err := add("update", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	if c.SessionUpdate != nil {
		h, err := NewSessionUpdateHandlerWithMiddleware(*c.SessionUpdate, middleware)
		if err := add("update", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	if c.Delete != nil {
		h, err := NewDeleteHandlerWithMiddleware(*c.Delete, middleware)
		if err := add("delete", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	if c.SessionDeletion != nil {
		h, err := NewSessionDeletionHandlerWithMiddleware(*c.SessionDeletion, middleware)
		if err := add("delete", h, err); err != nil {
			return identityhttp.Feature{}, err
		}
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "passkey", Operations: ops})
}

// validRegistrationAlgorithms mirrors the native passkey profile: nil is the
// ES256 default; an explicit list is a non-empty ordered unique subset.
func validRegistrationAlgorithms(algorithms []webauthn.Algorithm) bool {
	if algorithms == nil {
		return true
	}
	if len(algorithms) == 0 || len(algorithms) > 3 {
		return false
	}
	for i, algorithm := range algorithms {
		if algorithm != webauthn.ES256 && algorithm != webauthn.EdDSA && algorithm != webauthn.RS256 || slices.Contains(algorithms[:i], algorithm) {
			return false
		}
	}
	return true
}
