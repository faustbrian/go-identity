package postgres

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"slices"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// prepareClaim is the coordinator-owned identity-command-v1 mapping. It never
// serializes Command through JSON/reflection and is not an authority issuer.
// Directory IDs preserve their validated representation (including ULIDs);
// only the core fixed-width random CommandID is decoded to bytes.
// Every current closed core variant is mapped; invalid commands fail closed.
func prepareClaim(c identity.Command, key [32]byte) (claimRequest, error) {
	if key == ([32]byte{}) {
		return claimRequest{}, codecError()
	}
	var binding identity.CommandBinding
	var feature *identity.FeatureOperation
	payload := map[string][]byte{}
	var attrs []identity.AttributeUpdate
	attributeCommand := false
	switch {
	case isDeletion(c):
		var request identity.DeletionRequestCommandSpec
		if spec, ok := c.RequestDeletion(); ok {
			binding, request = spec.Binding, spec
		} else {
			spec, _ := c.ConfirmDeletion()
			binding, request = spec.Binding, spec.Request
			proof, _ := c.DeletionConfirmationProof()
			digest, err := proof.CommandDigest(key, "identity.deletion.confirm.proof", 4096)
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["proof"] = cborBytes(digest[:])
			envelope := spec.Grant.EnvelopeDigest()
			payload["proof_envelope"] = cborBytes(envelope[:])
		}
		digest, err := identity.DeletionIntentDigest(request)
		if err != nil {
			return claimRequest{}, codecError()
		}
		payload["deletion_intent"] = cborBytes(digest[:])
	case isAccountLinkPreparation(c):
		spec, _, _, _ := c.AccountLinkPreparationInput()
		binding = spec.Binding
		var err error
		payload, err = encodeAccountLinkPreparation(c, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isAccountUnlinkPreparation(c):
		spec, _, _ := c.AccountUnlinkPreparationInput()
		binding = spec.Binding
		var err error
		payload, err = encodeAccountUnlinkPreparation(c, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isDirectoryUserImport(c):
		s, _ := c.ImportDirectoryUser()
		binding = s.Binding
		digest, err := commandSecret(key, "directory-user-import.external-id", []byte(s.Snapshot.ExternalID), 128)
		if err != nil {
			return claimRequest{}, err
		}
		// The closed constructor binds tenant, canonical user and configured
		// source exactly to the public scope. Only the external ID is private.
		payload["external_id"] = cborBytes(digest)
		payload["source_version"] = cborUint(s.Snapshot.SourceVersion)
		payload["source_state"] = cborUint(uint64(s.Snapshot.State))
		payload["expected_user_version"] = cborUint(s.ExpectedUserVersion)
		payload["global_authority_id"] = cborText(s.Authority.GlobalID)
		payload["global_authority_version"] = cborUint(s.Authority.GlobalVersion)
		payload["tenant_authority_version"] = cborUint(s.Authority.TenantVersion)
		payload["actor_authority_version"] = cborUint(s.Authority.ActorVersion)
		payload["actor_policy_namespace"] = cborText(s.Authority.ActorPolicyNamespace)
	case isGlobalAuthorityAdvance(c):
		s, _ := c.GlobalAuthorityAdvance()
		binding = s.Binding
		payload["expected_global_version"] = cborUint(s.ExpectedVersion)
		payload["reason"] = cborUint(uint64(s.Reason))
		payload["consumer_manifest_sha256"] = cborBytes(s.ConsumerManifestSHA256[:])
	case isUserAnonymize(c):
		s, _ := c.UserAnonymize()
		binding = s.Binding
		payload["expected_user_version"] = cborUint(s.ExpectedUserVersion)
		payload["expected_authority_version"] = cborUint(s.ExpectedAuthorityVersion)
		payload["expected_privacy_epoch"] = cborUint(s.ExpectedPrivacyEpoch)
		payload["expected_legal_hold_version"] = cborUint(s.ExpectedLegalHoldVersion)
		payload["retention_policy_version"] = cborUint(s.RetentionPolicyVersion)
		payload["reason"] = cborText(string(s.Reason))
		payload["consumer_manifest_sha256"] = cborBytes(s.ConsumerManifestSHA256[:])
	case isCreation(c):
		s, _ := c.CreateUser()
		binding = s.Binding
		attrs = s.Attributes
		attributeCommand = true
		payload["status"] = cborText(string(s.Status))
		if s.LifecycleEventID != "" {
			payload["lifecycle_event_id"] = cborText(string(s.LifecycleEventID))
		}
	case isUpdate(c):
		s, _ := c.UpdateUser()
		binding = s.Binding
		attrs = s.Attributes
		attributeCommand = true
		payload["expected_version"] = cborUint(s.ExpectedVersion)
	case isProfile(c):
		s, _ := c.UpdateProfile()
		binding = s.Binding
		attrs = s.AdditionalFields
		attributeCommand = true
		payload["expected_version"] = cborUint(s.ExpectedVersion)
		for name, value := range map[string]string{"name": s.Name, "image": s.Image} {
			if value != "" {
				digest, e := commandSecret(key, "profile."+name, []byte(value), 4096)
				if e != nil {
					return claimRequest{}, e
				}
				payload[name] = cborBytes(digest)
			}
		}
	case isStatus(c):
		s, _ := c.UserStatus()
		binding = s.Binding
		payload["expected_version"] = cborUint(s.ExpectedVersion)
		payload["expected_authority_version"] = cborUint(s.ExpectedAuthorityVersion)
		payload["status_policy_version"] = cborUint(s.StatusPolicyVersion)
		payload["target_status"] = cborText(string(s.TargetStatus))
		if s.Reason != "" {
			payload["reason"] = cborText(s.Reason)
		}
		if !s.ExpiresAt.IsZero() {
			payload["expires_at"] = cborInt(s.ExpiresAt.UnixMicro())
		}
		consumers := s.RequiredConsumers()
		items := make([][]byte, len(consumers))
		for i, v := range consumers {
			items[i] = cborText(v)
		}
		payload["required_consumers"] = cborArray(items)
	case isCounterLink(c):
		s, counters, _ := c.AccountLinkCounterCommand()
		binding = s.Binding
		var err error
		payload, err = encodeLink(s, key)
		if err != nil {
			return claimRequest{}, err
		}
		payload["protected_counters"], err = encodeAccountLinkCounters(counters, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isLink(c):
		s, _ := c.LinkAccount()
		binding = s.Binding
		var err error
		payload, err = encodeLink(s, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isCounterUnlink(c):
		s, counters, _ := c.AccountUnlinkCounterCommand()
		binding = s.Binding
		var err error
		payload, err = encodeUnlink(s, key)
		if err != nil {
			return claimRequest{}, err
		}
		payload["protected_counters"], err = encodeAccountCommandCounters(counters, key, "account.unlink.counter.network")
		if err != nil {
			return claimRequest{}, err
		}
	case isUnlink(c):
		s, _ := c.UnlinkAccount()
		binding = s.Binding
		var err error
		payload, err = encodeUnlink(s, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isIdentifier(c):
		s, _ := c.ChangeIdentifier()
		binding = s.Binding
		var err error
		payload, err = encodeIdentifier(s, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isPrivacy(c):
		s, _ := c.RequestPrivacyExport()
		binding = s.Binding
		var err error
		payload, err = encodePrivacy(s, key)
		if err != nil {
			return claimRequest{}, err
		}
	case isFeature(c):
		s, _ := commandFeature(c)
		binding = s.Binding
		operation := s.Operation
		feature = &operation
		var err error
		payload, err = encodeFeature(s, key)
		if err != nil {
			return claimRequest{}, err
		}
		if s.Operation == SSOSAMLIDPConfirmationOperation() {
			if err := encodeSSOSAMLIDPConfirmationCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if s.Operation == identity.OAuthReauthenticationOperation() {
			if err := encodeOAuthReauthenticationCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if code, ok := c.OneTimeCode(); ok {
			// Opaque custody is separate from scalar metadata. The fixed path
			// cannot collide with feature.<name>; retained-key replay recomputes
			// from the original code, never from a storage verifier digest.
			digest, err := code.CommandDigest(key, "one-time-code")
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["one_time_code"] = cborBytes(digest[:])
		}
		if code, ok := c.RecoveryCode(); ok {
			// Preserve submitted recovery intent, never the enrolled verifier.
			// Type-specific framing and a separate claim member prevent OTP
			// relabelling even when the original credential bytes are identical.
			digest, err := code.KeyedDigest(key, []byte("identity.command.recovery-code.intent-v1"))
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["recovery_code"] = cborBytes(digest[:])
		}
		if cookie, ok := c.PreAuthCookie(); ok {
			// A changed submitted cookie is different command intent, even when
			// scalar flow metadata/code match. Only a keyed binding is retained;
			// native phases must still independently admit the original bearer.
			secret := []byte(cookie.Token())
			digest, err := commandSecret(key, "pre-auth-cookie", secret, 86)
			clear(secret)
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["pre_auth_cookie"] = cborBytes(digest)
		}
		if token, ok := c.SessionToken(); ok {
			// Distinct from pre-auth intent even for identical bearer bytes.
			secret := []byte(token.Token())
			digest, err := commandSecret(key, "session-token", secret, 86)
			clear(secret)
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["session_token"] = cborBytes(digest)
		}
		if hash, ok := c.PasswordHash(); ok {
			// Keep original verifier intent distinct from scalar fields. Neither
			// the journal nor its safe collision scope retains the verifier.
			secret := []byte(hash)
			digest, err := commandSecret(key, "password-hash", secret, 16384)
			clear(secret)
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["password_hash"] = cborBytes(digest)
		}
		if hash, ok := c.AdminPasswordSetHash(); ok {
			secret := []byte(hash)
			digest, err := commandSecret(key, "admin-password-set-hash", secret, 16384)
			clear(secret)
			if err != nil {
				return claimRequest{}, codecError()
			}
			payload["admin_password_set_hash"] = cborBytes(digest)
		}
		if _, ok := c.PasswordChangeFeature(); ok {
			if err := encodePasswordChangeCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordFirstSetFeature(); ok {
			if err := encodePasswordFirstSetCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.OAuthFirstPasswordFeature(); ok {
			if err := encodeOAuthFirstPasswordCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordResetFeature(); ok {
			if err := encodePasswordResetCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordResetInputFeature(); ok {
			if err := encodePasswordResetInputCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, input := c.RequiredPasswordChangeInputFeature(); input {
			if err := encodeRequiredPasswordChangeCustody(c, key, payload, true); err != nil {
				return claimRequest{}, err
			}
		} else if _, generated := c.RequiredPasswordChangeFeature(); generated {
			if err := encodeRequiredPasswordChangeCustody(c, key, payload, false); err != nil {
				return claimRequest{}, err
			}
		}
		if _, input := c.OTPPasswordResetInputFeature(); input {
			if err := encodeEmailOTPResetCustody(c, key, payload, true); err != nil {
				return claimRequest{}, err
			}
		} else if _, generated := c.OTPPasswordResetFeature(); generated {
			if err := encodeEmailOTPResetCustody(c, key, payload, false); err != nil {
				return claimRequest{}, err
			}
		}
		if _, input := c.PhonePasswordResetInputFeature(); input {
			if err := encodePhonePasswordResetCustody(c, key, payload, true); err != nil {
				return claimRequest{}, err
			}
		} else if _, generated := c.PhonePasswordResetFeature(); generated {
			if err := encodePhonePasswordResetCustody(c, key, payload, false); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordSigninFeature(); ok {
			if err := encodePasswordSigninCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordSignupFeature(); ok {
			if err := encodePasswordSignupCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
		if _, ok := c.PasswordSignupInputFeature(); ok {
			if err := encodePasswordSignupInputCustody(c, key, payload); err != nil {
				return claimRequest{}, err
			}
		}
	default:
		return claimRequest{}, codecError()
	}
	fields := map[string][]byte{}
	for _, a := range attrs {
		value, e := encodeAttribute(a.Value)
		if e != nil {
			return claimRequest{}, e
		}
		// Commands do not carry schema sensitivity metadata. Conservatively digest
		// every attribute; safe collision fields never persist private values.
		digest, e := commandSecret(key, "attributes."+a.Name, value, 1<<19)
		if e != nil {
			return claimRequest{}, e
		}
		fields[a.Name] = cborBytes(digest)
	}
	if attributeCommand {
		payload["attributes"] = cborMap(fields)
	}
	scope := commandScope(binding)
	if feature != nil {
		scope["feature_owner"] = cborText(feature.Owner)
		scope["record_requirement"] = cborUint(uint64(feature.RecordRequirement))
		if feature.SubjectRequirement != identity.FeatureSubjectUser {
			scope["subject_requirement"] = cborUint(uint64(feature.SubjectRequirement))
		}
		if feature.VersionPolicy != identity.FeatureVersionSequential {
			scope["version_policy"] = cborUint(uint64(feature.VersionPolicy))
		}
	}
	safe := cborMap(scope)
	scope["payload"] = cborMap(payload)
	canonical := cborMap(scope)
	if len(canonical) > 1<<20 || len(safe) > 65536 {
		return claimRequest{}, codecError()
	}
	return claimRequest{commandID: binding.CommandID, tenant: binding.TenantID, purpose: binding.OperationID, canonical: canonical, safeFields: safe, source: &c, feature: feature}, nil
}

func commandSafeFields(b identity.CommandBinding, feature *identity.FeatureOperation) []byte {
	scope := commandScope(b)
	if feature != nil {
		scope["feature_owner"] = cborText(feature.Owner)
		scope["record_requirement"] = cborUint(uint64(feature.RecordRequirement))
		if feature.SubjectRequirement != identity.FeatureSubjectUser {
			scope["subject_requirement"] = cborUint(uint64(feature.SubjectRequirement))
		}
		if feature.VersionPolicy != identity.FeatureVersionSequential {
			scope["version_policy"] = cborUint(uint64(feature.VersionPolicy))
		}
	}
	return cborMap(scope)
}

func isCreation(c identity.Command) bool { _, ok := c.CreateUser(); return ok }
func isDeletion(c identity.Command) bool {
	_, request := c.RequestDeletion()
	_, confirm := c.ConfirmDeletion()
	return request || confirm
}
func isUpdate(c identity.Command) bool      { _, ok := c.UpdateUser(); return ok }
func isProfile(c identity.Command) bool     { _, ok := c.UpdateProfile(); return ok }
func isStatus(c identity.Command) bool      { _, ok := c.UserStatus(); return ok }
func isLink(c identity.Command) bool        { _, ok := c.LinkAccount(); return ok }
func isCounterLink(c identity.Command) bool { _, _, ok := c.AccountLinkCounterCommand(); return ok }
func isCounterUnlink(c identity.Command) bool {
	_, _, ok := c.AccountUnlinkCounterCommand()
	return ok
}
func isAccountUnlinkPreparation(c identity.Command) bool {
	_, _, ok := c.AccountUnlinkPreparationInput()
	return ok
}
func isAccountLinkPreparation(c identity.Command) bool {
	_, _, _, ok := c.AccountLinkPreparationInput()
	return ok
}
func isUnlink(c identity.Command) bool     { _, ok := c.UnlinkAccount(); return ok }
func isIdentifier(c identity.Command) bool { _, ok := c.ChangeIdentifier(); return ok }
func isPrivacy(c identity.Command) bool    { _, ok := c.RequestPrivacyExport(); return ok }
func isFeature(c identity.Command) bool    { _, ok := commandFeature(c); return ok }
func isDirectoryUserImport(c identity.Command) bool {
	_, ok := c.ImportDirectoryUser()
	return ok
}
func isGlobalAuthorityAdvance(c identity.Command) bool {
	_, ok := c.GlobalAuthorityAdvance()
	return ok
}
func isUserAnonymize(c identity.Command) bool {
	_, ok := c.UserAnonymize()
	return ok
}

// Select the explicit native variants whose protected values cannot be
// represented or fingerprinted by the legacy feature projection.
func commandFeature(c identity.Command) (identity.FeatureCommandSpec, bool) {
	if s, ok := c.OTPPasswordResetInputFeature(); ok {
		return s, true
	}
	if s, ok := c.OTPPasswordResetFeature(); ok {
		return s, true
	}
	if s, ok := c.RequiredPasswordChangeInputFeature(); ok {
		return s, true
	}
	if s, ok := c.RequiredPasswordChangeFeature(); ok {
		return s, true
	}
	if s, ok := c.AdminPasswordSetFeature(); ok {
		return s, true
	}
	if s, ok := c.OAuthReauthenticationFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordFirstSetFeature(); ok {
		return s, true
	}
	if s, ok := c.OAuthFirstPasswordFeature(); ok {
		return s, true
	}
	if s, ok := c.SAMLIDPConfirmationFeature(); ok {
		return s, true
	}
	if s, ok := c.PhonePasswordResetInputFeature(); ok {
		return s, true
	}
	if s, ok := c.PhonePasswordResetFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordResetInputFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordSignupInputFeature(); ok {
		return s, true
	}
	if s, ok := c.Feature(); ok {
		if s.Operation.OperationID == "identity.password.set" || s.Operation.OperationID == identity.AdminPasswordSetOperation().OperationID || s.Operation.OperationID == identity.OAuthReauthenticationOperation().OperationID {
			return identity.FeatureCommandSpec{}, false
		}
		// Signin's scalar metadata alone cannot stand in for the paired
		// password/cookie variant, including preparation and restored plans.
		if passwordSigninOperation(s.Operation) || passwordRegistrationOperation(s.Operation) || passwordResetOperation(s.Operation) || s.Operation.OperationID == identity.OTPPasswordResetOperation().OperationID || s.Operation.OperationID == "identity.phone.password-reset-complete" || s.Operation.OperationID == ssoSAMLIDPConfirmationPurpose {
			return identity.FeatureCommandSpec{}, false
		}
		return s, true
	}
	if s, ok := c.PasswordSigninFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordSignupFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordChangeFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordResetFeature(); ok {
		return s, true
	}
	s, ok := c.PasswordHashFeature()
	if !ok || !credentialReplacementOperation(s.Operation) || s.Operation == identity.RequiredPasswordChangeOperation() {
		return identity.FeatureCommandSpec{}, false
	}
	return s, true
}

// First-password intent must bind the original verifier, OTP and source-session
// bearer together. Only keyed digests enter the claim; admission and verifier
// persistence remain the native password owner's responsibility.
func encodePasswordFirstSetCustody(c identity.Command, key [32]byte, payload map[string][]byte) error {
	hash, code, bearer, ok := c.PasswordFirstSetCustody()
	if !ok {
		return codecError()
	}
	for _, input := range []struct {
		path    string
		value   []byte
		maximum int
	}{
		{"password-first-set-hash", []byte(hash.String()), 16384},
		{"password-first-set-session", []byte(bearer.Token()), 86},
	} {
		digest, err := commandSecret(key, input.path, input.value, input.maximum)
		clear(input.value)
		if err != nil {
			return err
		}
		payload[input.path] = cborBytes(digest)
	}
	digest, err := code.CommandDigest(key, "password-first-set-code")
	if err != nil {
		return codecError()
	}
	payload["password-first-set-code"] = cborBytes(digest[:])
	return nil
}

func commandScope(b identity.CommandBinding) map[string][]byte {
	id, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	scope := map[string][]byte{
		"profile": cborText("identity-command-v1"), "command_id": cborBytes(id),
		"tenant_id": cborText(string(b.TenantID)), "user_id": cborText(string(b.UserID)),
		"actor_id": cborText(string(b.ActorID)), "actor_kind": cborText(string(b.ActorKind)),
		"purpose": cborText(b.OperationID), "policy_id": cborText(b.PolicyID),
		"policy_version": cborUint(b.PolicyVersion), "schema_id": cborText(b.SchemaID),
		"schema_version": cborUint(uint64(b.SchemaVersion)), "correlation_id": cborText(b.CorrelationID),
	}
	if b.RecordID != "" {
		scope["record_id"] = cborText(b.RecordID)
	}
	if b.AnonymousFlowID != "" {
		scope["anonymous_flow_id"] = cborText(b.AnonymousFlowID)
	}
	if b.LinkMode != 0 {
		scope["link_mode"] = cborUint(uint64(b.LinkMode))
	}
	return scope
}

func encodeAttribute(v identity.AttributeValue) ([]byte, error) {
	var value []byte
	if v.Kind == identity.AttributeStringList {
		items := make([][]byte, len(v.List))
		for i, s := range v.List {
			items[i] = cborText(s.String)
		}
		value = cborArray(items)
	} else {
		switch v.Kind {
		case identity.AttributeString:
			value = cborText(v.Scalar.String)
		case identity.AttributeBool:
			value = []byte{0xf4}
			if v.Scalar.Bool {
				value[0] = 0xf5
			}
		case identity.AttributeInt64:
			value = cborInt(v.Scalar.Int64)
		case identity.AttributeTime:
			if !postgresExactTime(v.Scalar.Time) {
				return nil, codecError()
			}
			value = cborInt(v.Scalar.Time.UnixMicro())
		default:
			return nil, codecError()
		}
	}
	return cborMap(map[string][]byte{"kind": cborText(string(v.Kind)), "value": value}), nil
}

func postgresExactTime(t time.Time) bool {
	// The persisted instant is UTC; checking the supplied display-zone year
	// would admit out-of-range instants and reject equivalent valid ones.
	year := t.UTC().Year()
	return !t.IsZero() && year >= 1 && year <= 9999 && t.Nanosecond()%1000 == 0
}

func commandSecret(key [32]byte, path string, secret []byte, bound int) ([]byte, error) {
	if key == ([32]byte{}) || len(path) == 0 || len(path) > 4096 || !utf8.ValidString(path) || bound < 0 || bound > 1<<20 || len(secret) > bound {
		return nil, codecError()
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("identity-command-secret-v1"))
	var lengths [8]byte
	binary.BigEndian.PutUint32(lengths[:4], uint32(len(path)))
	_, _ = mac.Write(lengths[:4])
	_, _ = mac.Write([]byte(path))
	binary.BigEndian.PutUint64(lengths[:], uint64(len(secret)))
	_, _ = mac.Write(lengths[:])
	_, _ = mac.Write(secret)
	return mac.Sum(nil), nil
}

func codecError() error { return identity.InvalidInputError{Field: "command_encoding"} }

// These closed encoders only consume bounded constructor-validated core values.
// No generic untrusted CBOR parser, tags, floats or indefinite items are exposed.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= 255:
		return []byte{major<<5 | 24, byte(n)}
	case n <= 65535:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n <= 4294967295:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	default:
		return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
	}
}
func cborUint(n uint64) []byte { return cborHead(0, n) }
func cborInt(n int64) []byte {
	if n >= 0 {
		return cborUint(uint64(n))
	}
	return cborHead(1, uint64(-(n + 1)))
}
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborArray(values [][]byte) []byte {
	out := cborHead(4, uint64(len(values)))
	for _, v := range values {
		out = append(out, v...)
	}
	return out
}
func cborMap(values map[string][]byte) []byte {
	type entry struct{ key, value []byte }
	entries := make([]entry, 0, len(values))
	for k, v := range values {
		entries = append(entries, entry{cborText(k), v})
	}
	slices.SortFunc(entries, func(a, b entry) int { return bytes.Compare(a.key, b.key) })
	out := cborHead(5, uint64(len(entries)))
	for _, e := range entries {
		out = append(out, e.key...)
		out = append(out, e.value...)
	}
	return out
}
