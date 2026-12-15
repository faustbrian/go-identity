package postgres

import (
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// MapCaptchaUse appends token-free signed CAPTCHA custody to the protected
// feature's complete native fields without replacing its binding or schema.
// The consumer command, verified actor, tenant, subject/anonymous flow and
// operation must match the precheck exactly. The captcha namespace is reserved.
// Risk policy remains separate from authorization policy. Construction copies
// fields, performs no callbacks/IO and grants no durable use or permission.
// The returned plan must be enlisted with the native risk owner in the sole
// coordinator; reservation and all domain-time phases remain mandatory.
// Inputs must not be concurrently mutated. Zero/invalid input returns a redacted
// ErrInvalidEvidenceExecution and zero outputs.
func MapCaptchaUse(use risk.CaptchaEvidenceUse, spec identity.FeatureCommandSpec) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	return mapCaptchaUseCommand(use, spec, identity.NewFeatureCommand)
}

// MapCaptchaUsePasswordSignup attaches signed CAPTCHA use to the exact anonymous
// email signup command. It preserves the original opaque input or prepared
// verifier and its paired pre-auth cookie; neither can enter ordinary feature
// custody. Use the same signed proof for preparation and execution. This does
// not verify a provider, establish freshness, or reserve or consume evidence.
func MapCaptchaUsePasswordSignup(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	return mapCaptchaUseSignup(use, command, captchaPasswordSignupOperation)
}

// MapCaptchaUseUsernameSignup attaches signed CAPTCHA use to the exact
// anonymous username registration. The use must come from its original
// pre-auth flow. Both the original opaque password and the generated verifier
// keep their paired cookie and native variant. This mapping grants no
// registration authority and does not reserve or consume evidence.
func MapCaptchaUseUsernameSignup(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	if use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseSignup(use, command, captchaUsernameSignupOperation)
}

func mapCaptchaUseSignup(use risk.CaptchaEvidenceUse, command identity.Command, matches func(identity.FeatureOperation) bool) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	if spec, ok := command.PasswordSignupInputFeature(); ok && matches(spec.Operation) {
		secret, cookie, owned := command.PasswordSignupInputCustody()
		if owned {
			return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
				return identity.NewFeaturePasswordSignupInputCommand(s, secret, cookie)
			})
		}
	}
	if spec, ok := command.PasswordSignupFeature(); ok && matches(spec.Operation) {
		hash, cookie, owned := command.PasswordSignupCustody()
		if owned {
			return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
				return identity.NewFeaturePasswordSignupCommand(s, hash, cookie)
			})
		}
	}
	return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
}

// MapCaptchaUsePasswordSignin attaches signed CAPTCHA use only to anonymous
// email/password signin with original pre-auth flow custody. It preserves the
// original opaque password and paired cookie; neither enters ordinary feature
// custody. Use the same signed proof for admission and execution. This does not
// authenticate a password, verify a provider, reserve or consume evidence.
// Username, phone and user-subject signin profiles are not supported.
func MapCaptchaUsePasswordSignin(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	spec, ok := command.PasswordSigninFeature()
	if !ok || !captchaPasswordSigninOperation(spec.Operation) || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	secret, cookie, owned := command.PasswordSigninCustody()
	if !owned {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
	})
}

// MapCaptchaUsePhonePasswordSignin attaches signed CAPTCHA use only to the exact
// anonymous phone/password signin command with original pre-auth flow custody.
// It preserves the original opaque password and paired cookie without exposing
// either through ordinary feature custody. The native phone signin owner must
// enlist the returned plan in its existing coordinator Work; this pure mapping
// authenticates neither password nor browser and reserves or consumes nothing.
// Email, username, OTP, MFA and user-subject profiles remain unsupported here.
func MapCaptchaUsePhonePasswordSignin(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	spec, ok := command.PasswordSigninFeature()
	if !ok || !captchaPhonePasswordSigninOperation(spec.Operation) || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	secret, cookie, owned := command.PasswordSigninCustody()
	if !owned {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
	})
}

// MapCaptchaUseUsernamePasswordSignin attaches signed CAPTCHA use only to the
// exact anonymous username/password signin command with original pre-auth flow
// custody. It preserves the original opaque password, paired cookie and native
// fields without exposing them through ordinary feature custody. The username
// signin owner must enlist the returned plan in its existing coordinator Work;
// this pure mapping authenticates neither password nor browser and reserves or
// consumes nothing. Email, phone, OTP, MFA and user-subject profiles remain
// unsupported here. Invalid inputs return ErrInvalidEvidenceExecution and zero
// outputs; inputs must not be concurrently mutated.
func MapCaptchaUseUsernamePasswordSignin(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	spec, ok := command.PasswordSigninFeature()
	if !ok || !captchaUsernamePasswordSigninOperation(spec.Operation) || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	secret, cookie, owned := command.PasswordSigninCustody()
	if !owned {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeaturePasswordSigninCommand(s, secret, cookie)
	})
}

func captchaPasswordSignupOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.signup",
		SchemaID: "password-signup", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow})
}

func captchaUsernameSignupOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signup",
		SchemaID: "username-signup", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow})
}

func captchaPasswordSigninOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.signin",
		SchemaID: "password-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow})
}

func captchaPhonePasswordSigninOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.password-signin",
		SchemaID: "phone-password-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow})
}

func captchaUsernamePasswordSigninOperation(op identity.FeatureOperation) bool {
	return op == (identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signin",
		SchemaID: "username-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
		SubjectRequirement: identity.FeatureSubjectAnonymousFlow})
}

func mapCaptchaUseCommand(use risk.CaptchaEvidenceUse, spec identity.FeatureCommandSpec,
	build func(identity.FeatureCommandSpec) (identity.Command, error),
) (identity.Command, identitypostgres.CaptchaEvidencePlan, error) {
	p := use.Prepared()
	if p.Signature == ([32]byte{}) || !captchaUseBindingMatches(p, spec) || len(spec.Fields) > 99 {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	fields := make([]identity.FeatureField, 0, len(spec.Fields)+27+2*len(p.Original.Binding.Replay.Keys))
	for _, field := range spec.Fields {
		if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
			return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
		}
		fields = append(fields, field)
	}
	fields = append(fields, captchaPreparedFields(p.Original)...)
	fields = append(fields, textField("captcha.issuance-command", p.Original.Binding.CommandID),
		bytesField("captcha.use-evidence", p.EvidenceDigest), bytesField("captcha.use-signature", p.Signature),
		identity.FeatureField{Name: "captcha.use-issued-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: p.IssuedAt}},
		// CheckedAt is signed at nanosecond precision, unlike database times.
		// Canonical text conserves those bytes without truncation or resigning.
		textField("captcha.use-checked-at", p.CheckedAt.Format(time.RFC3339Nano)))
	spec.Fields = fields
	command, err := build(spec)
	if err != nil {
		return identity.Command{}, identitypostgres.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return command, captchaUsePlan(p), nil
}

func captchaUseFeature(command identity.Command) (identity.FeatureCommandSpec, bool) {
	if spec, ok := command.Feature(); ok {
		return spec, true
	}
	if spec, ok := command.PasswordSignupInputFeature(); ok && (captchaPasswordSignupOperation(spec.Operation) || captchaUsernameSignupOperation(spec.Operation)) {
		return spec, true
	}
	if spec, ok := command.PasswordSignupFeature(); ok && (captchaPasswordSignupOperation(spec.Operation) || captchaUsernameSignupOperation(spec.Operation)) {
		return spec, true
	}
	if spec, ok := command.PasswordSigninFeature(); ok && (captchaPasswordSigninOperation(spec.Operation) || captchaPhonePasswordSigninOperation(spec.Operation) || captchaUsernamePasswordSigninOperation(spec.Operation)) {
		return spec, true
	}
	return identity.FeatureCommandSpec{}, false
}

func captchaUseBindingMatches(p risk.PreparedCaptchaEvidenceUse, s identity.FeatureCommandSpec) bool {
	b, f := s.Binding, p.Original.Binding.Replay.Flow
	return b.ValidateFor(s.Operation) == nil && b.OperationID != "identity.risk.captcha-issue" &&
		string(b.CommandID) == p.ConsumerCommandID && p.ConsumerCommandID != p.Original.Binding.CommandID &&
		string(b.ActorID) == p.ConsumerActor && string(b.TenantID) == f.Tenant &&
		string(b.UserID) == f.Subject && b.AnonymousFlowID == f.AnonymousFlow && b.OperationID == string(f.Operation)
}

func captchaUsePlan(p risk.PreparedCaptchaEvidenceUse) identitypostgres.CaptchaEvidencePlan {
	return identitypostgres.CaptchaEvidencePlan{IssuanceCommandID: p.Original.Binding.CommandID,
		KeyVersion: p.Original.Binding.KeyVersion, PolicyVersion: p.Original.Binding.PolicyVersion,
		OriginalSignature: p.Original.Signature, EvidenceDigest: p.EvidenceDigest, Signature: p.Signature,
		IssuedAt: p.IssuedAt, CheckedAt: p.CheckedAt, ExpiresAt: p.ExpiresAt}
}

func restoreCaptchaUseCommand(command identity.Command, keys []risk.EvidenceKey, policy uint64) (risk.CaptchaEvidenceUseClaim, error) {
	fail := func() (risk.CaptchaEvidenceUseClaim, error) {
		return risk.CaptchaEvidenceUseClaim{}, risk.ErrInvalidEvidenceExecution
	}
	spec, ok := captchaUseFeature(command)
	if !ok || spec.Binding.ValidateFor(spec.Operation) != nil || len(keys) < 1 || len(keys) > 16 || policy == 0 {
		return fail()
	}
	if passkeySigninCaptchaOperation(spec.Operation) {
		return restorePasskeySigninCaptchaUse(command, keys, policy)
	}
	var original []identity.FeatureField
	extras := make(map[string]identity.FeatureValue, 5)
	for _, field := range spec.Fields {
		switch field.Name {
		case "captcha.issuance-command", "captcha.use-evidence", "captcha.use-signature", "captcha.use-issued-at", "captcha.use-checked-at":
			extras[field.Name] = field.Value
		default:
			if field.Name == "captcha" || strings.HasPrefix(field.Name, "captcha.") {
				original = append(original, field)
			}
		}
	}
	if len(extras) != 5 || len(original) < 24 || len(original) > 54 {
		return fail()
	}
	issuance := extras["captcha.issuance-command"]
	evidence, signature := extras["captcha.use-evidence"], extras["captcha.use-signature"]
	issued, checked := extras["captcha.use-issued-at"], extras["captcha.use-checked-at"]
	if issuance.Kind != identity.FeatureText || evidence.Kind != identity.FeatureBytes || signature.Kind != identity.FeatureBytes ||
		len(evidence.Bytes) != 32 || len(signature.Bytes) != 32 || issued.Kind != identity.FeatureTime || checked.Kind != identity.FeatureText || len(checked.Text) > 35 {
		return fail()
	}
	checkedAt, err := time.Parse(time.RFC3339Nano, checked.Text)
	if err != nil || checkedAt.Location() != time.UTC || checkedAt.Format(time.RFC3339Nano) != checked.Text {
		return fail()
	}
	// This private projection only reuses the closed original-custody codec. It
	// is never admitted, fingerprinted or used as an issuance journal binding:
	// the real original journal retains its own actor/policy/correlation linkage.
	op := CaptchaIssueOperation(spec.Operation.SubjectRequirement)
	b := spec.Binding
	b.CommandID, b.RecordID = identity.CommandID(issuance.Text), issuance.Text
	b.OperationID, b.SchemaID, b.SchemaVersion, b.PolicyVersion = op.OperationID, op.SchemaID, op.SchemaVersion, policy
	originalCommand, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: original})
	if err != nil {
		return fail()
	}
	issue, err := restoreCaptchaCommand(originalCommand, keys, policy)
	if err != nil {
		return fail()
	}
	p := risk.PreparedCaptchaEvidenceUse{Original: issue.Prepared(), ConsumerCommandID: string(spec.Binding.CommandID), ConsumerActor: string(spec.Binding.ActorID),
		EvidenceDigest: [32]byte(evidence.Bytes), Signature: [32]byte(signature.Bytes), IssuedAt: issued.Time, CheckedAt: checkedAt, ExpiresAt: issue.Prepared().ExpiresAt}
	if !captchaUseBindingMatches(p, spec) {
		return fail()
	}
	// The native signin evaluator admits only original anonymous pre-auth
	// custody. Keep that closed profile when restoring caller-built commands.
	if _, signin := command.PasswordSigninFeature(); (signin || captchaUsernameSignupOperation(spec.Operation)) && p.Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return fail()
	}
	for _, key := range keys {
		if claim, err := key.RestoreCaptchaUse(p); err == nil {
			return claim, nil
		}
	}
	return fail()
}

// ValidateCaptchaUseCommand authenticates the complete closed consuming custody
// and exact scalar plan under the selected immutable current verifier profiles.
// It runs no clocks, callbacks or SQL and grants no journal/freshness/permission
// authority. Reservation and domain-time expiry/current-authority checks remain
// required. A retained signature from an unselected profile is insufficient.
func (r *Repository) ValidateCaptchaUseCommand(command identity.Command, plan identitypostgres.CaptchaEvidencePlan) error {
	if r == nil || r.schema == "" || len(r.captcha) == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	claim, err := restoreCaptchaUseCommand(command, r.keys, r.policy)
	if err != nil {
		return err
	}
	p := claim.Prepared()
	expected := captchaUsePlan(p)
	if spec, ok := captchaUseFeature(command); ok && passkeySigninCaptchaOperation(spec.Operation) {
		expected = passkeySigninCaptchaUsePlan(p)
	}
	if expected != plan {
		return risk.ErrInvalidEvidenceExecution
	}
	for _, custody := range r.captcha {
		if _, err := custody.RestoreCaptchaIssue(p.Original); err == nil {
			return nil
		}
	}
	return risk.ErrInvalidEvidenceExecution
}
