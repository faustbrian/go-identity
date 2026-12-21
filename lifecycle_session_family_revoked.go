package identity

// LifecycleSessionFamilyRevokedV1 names the durable native family-revocation
// catalog event. Construction does not revoke a family or establish commit.
const LifecycleSessionFamilyRevokedV1 LifecycleEventSchemaV1 = "session_family.revoked.v1"

// LifecycleAggregateSessionFamilyV1 identifies an opaque native family, never
// a session bearer, family membership list or independent revocation authority.
const LifecycleAggregateSessionFamilyV1 LifecycleAggregateKindV1 = "session_family"

// LifecycleSessionFamilyRevokedPayloadV1 records the positive predecessor of
// the native family transition. AggregateVersion must be its immediate successor.
// The closed wire payload fixes revoked=true and contains no token or reason.
type LifecycleSessionFamilyRevokedPayloadV1 struct{ BeforeVersion uint64 }

func validSessionFamilyRevokedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleSessionFamilyRevokedV1 && s.AggregateKind == LifecycleAggregateSessionFamilyV1 &&
		s.SessionFamilyRevoked.BeforeVersion > 0 && s.SessionFamilyRevoked.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.SessionFamilyRevoked.BeforeVersion+1 &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{}) &&
		s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{}) && s.EpochUnavailable == (LifecycleRiskEpochUnavailablePayloadV1{}) &&
		s.SessionRevoked == (LifecycleSessionRevokedPayloadV1{})
}
