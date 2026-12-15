package postgres

import (
	"fmt"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CaptchaEvidencePlan freezes token-free signed consuming custody separately
// from CAPTCHA issuance replay ownership. OriginalSignature commits to the full
// original signed flow/configuration carried by the immutable native command.
// Its authoritative command fingerprint must also cover every target/version
// field. PolicyVersion belongs to risk, not the command's authorization policy.
// This scalar declaration proves neither authenticity nor durable state. The
// native risk owner must authenticate it and perform all one-use phases inside
// the sole coordinator. Execution remains closed until those phases exist.
// Copies own their scalars; callers must not mutate input during preparation.
type CaptchaEvidencePlan struct {
	IssuanceCommandID                            string
	KeyVersion                                   uint32
	PolicyVersion                                uint64
	OriginalSignature, EvidenceDigest, Signature [32]byte
	IssuedAt, CheckedAt, ExpiresAt               time.Time
	// PasskeySigninAnonymousFlow retains the distinct original anonymous
	// pre-auth scope only for the exact passkey sign-in CAPTCHA bridge. The
	// native risk owner authenticates it against the signed original; it is
	// not a replacement for the verified command's self-user binding.
	PasskeySigninAnonymousFlow string
}

// Format hides private issuance/consumer linkage for every format verb.
func (CaptchaEvidencePlan) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CaptchaEvidencePlan(redacted)"))
}

// MarshalJSON rejects private signed custody serialization.
func (CaptchaEvidencePlan) MarshalJSON() ([]byte, error) { return nil, invalidPlan() }

// MarshalText rejects private signed custody serialization.
func (CaptchaEvidencePlan) MarshalText() ([]byte, error) { return nil, invalidPlan() }

func validateCaptchaEvidencePlan(b identity.CommandBinding, p CommandPlan) error {
	c := p.CaptchaEvidence
	if c == nil {
		return nil
	}
	if p.Feature == nil || p.SubjectType == "" || p.CaptchaReplayReservation || captchaReplayOperation(p.Feature.Operation) || c.IssuanceCommandID == string(b.CommandID) || c.KeyVersion == 0 || c.PolicyVersion == 0 || c.OriginalSignature == ([32]byte{}) || c.EvidenceDigest == ([32]byte{}) || c.Signature == ([32]byte{}) || !validRiskTime(c.IssuedAt, true) || !validRiskTime(c.CheckedAt, false) || !validRiskTime(c.ExpiresAt, true) || c.CheckedAt.Before(c.IssuedAt) || !c.CheckedAt.Before(c.ExpiresAt) || !c.ExpiresAt.After(c.IssuedAt) || c.ExpiresAt.Sub(c.IssuedAt) > 2*time.Minute {
		return invalidPlan()
	}
	if _, err := identity.ParseCommandID(c.IssuanceCommandID); err != nil {
		return invalidPlan()
	}
	if p.RiskEvidence != nil && c.PolicyVersion != p.RiskEvidence.PolicyVersion || p.CommandCounters != nil && c.PolicyVersion != p.CommandCounters.PolicyVersion {
		return invalidPlan()
	}
	if (c.PasskeySigninAnonymousFlow != "" || passkeyMFAOperation(p)) && !validPasskeySigninCaptchaBridge(b, p) {
		return invalidPlan()
	}
	return nil
}

func cloneCaptchaEvidencePlan(p *CaptchaEvidencePlan) *CaptchaEvidencePlan {
	if p == nil {
		return nil
	}
	copy := *p
	return &copy
}

func encodeCaptchaEvidencePlan(p *CaptchaEvidencePlan) []byte {
	fields := map[string][]byte{
		"issuance_command_id": cborText(p.IssuanceCommandID),
		"key_version":         cborUint(uint64(p.KeyVersion)), "policy_version": cborUint(p.PolicyVersion),
		"original_signature": cborBytes(p.OriginalSignature[:]), "evidence_digest": cborBytes(p.EvidenceDigest[:]), "signature": cborBytes(p.Signature[:]),
		"issued_at": cborText(p.IssuedAt.Format(time.RFC3339Nano)), "checked_at": cborText(p.CheckedAt.Format(time.RFC3339Nano)), "expires_at": cborText(p.ExpiresAt.Format(time.RFC3339Nano)),
	}
	if p.PasskeySigninAnonymousFlow != "" {
		fields["profile"] = cborText(passkeySigninCaptchaBridgeProfile)
		fields["passkey_signin_anonymous_flow"] = cborText(p.PasskeySigninAnonymousFlow)
	}
	return cborMap(fields)
}

func readCaptchaEvidencePlan(r *planReader) *CaptchaEvidencePlan {
	p := &CaptchaEvidencePlan{}
	count, ok := r.head(5)
	if !r.ok || !ok || count != 9 && count != 11 {
		r.ok = false
		return p
	}
	seen := make(map[string]bool, count)
	for range count {
		key := r.string(32)
		if seen[key] {
			r.ok = false
			return p
		}
		seen[key] = true
		switch key {
		case "profile":
			if count != 11 {
				r.ok = false
				return p
			}
			r.consume(cborText(passkeySigninCaptchaBridgeProfile))
		case "passkey_signin_anonymous_flow":
			if count != 11 {
				r.ok = false
				return p
			}
			p.PasskeySigninAnonymousFlow = r.string(128)
			if !boundedRiskScope(p.PasskeySigninAnonymousFlow) {
				r.ok = false
				return p
			}
		case "issuance_command_id":
			p.IssuanceCommandID = r.string(22)
		case "key_version":
			p.KeyVersion = uint32(r.number(math.MaxUint32))
		case "policy_version":
			p.PolicyVersion = r.number(math.MaxUint64)
		case "original_signature":
			r.digest(&p.OriginalSignature)
		case "evidence_digest":
			r.digest(&p.EvidenceDigest)
		case "signature":
			r.digest(&p.Signature)
		case "issued_at":
			p.IssuedAt = readRiskTime(r)
		case "checked_at":
			p.CheckedAt = readRiskTime(r)
		case "expires_at":
			p.ExpiresAt = readRiskTime(r)
		default:
			r.ok = false
			return p
		}
	}
	if count == 11 && (!seen["profile"] || !seen["passkey_signin_anonymous_flow"]) {
		r.ok = false
	}
	return p
}
