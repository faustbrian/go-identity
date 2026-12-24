package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

const (
	captchaOriginalFormat = 2
	captchaAliasBytes     = 4 + sha256.Size
	captchaOriginalFixed  = 8 + 3*sha256.Size + 1
)

type retainedCaptchaOriginal struct {
	preparedAt                     time.Time
	configurationDigest, signature [32]byte
	intentShape                    [32]byte
	aliases                        []risk.CaptchaReplayDigest
}

func (c recordCipher) sealCaptchaWithOriginal(ctx context.Context, b identity.CommandBinding, r risk.CaptchaEvidenceRecord, original risk.CaptchaEvidenceIssue) ([]byte, error) {
	p := original.Prepared()
	if !captchaOriginalMatchesRow(p.Binding, b, r) || p.Signature == ([32]byte{}) || p.ConfigurationDigest == ([32]byte{}) {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	materialized, err := original.Materialize(r.IssuedAt)
	if err != nil || materialized != r {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	ref := r.Reference.Reveal()
	if _, err := risk.ParseCaptchaEvidenceRef(ref); err != nil {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	aliases := p.Binding.Replay.Keys
	if len(aliases) == 0 || len(aliases) > 16 || !recordTime(p.PreparedAt) {
		return nil, risk.ErrInvalidEvidenceExecution
	}
	// Keep only signed facts that the existing bound row and reference cannot
	// supply. Even with 16 aliases this fits the 1,024-byte response column.
	plain := make([]byte, 0, 2+len(ref)+captchaOriginalFixed+len(aliases)*captchaAliasBytes)
	defer func() { clear(plain) }()
	plain = append(plain, captchaOriginalFormat, byte(len(ref)))
	plain = append(plain, ref...)
	plain = binary.BigEndian.AppendUint64(plain, uint64(p.PreparedAt.UnixMicro()))
	plain = append(plain, p.ConfigurationDigest[:]...)
	plain = append(plain, p.Signature[:]...)
	shape := captchaOriginalIntentShape(p.Binding)
	plain = append(plain, shape[:]...)
	plain = append(plain, byte(len(aliases)))
	for _, alias := range aliases {
		digest, err := base64.RawURLEncoding.Strict().DecodeString(alias.Fingerprint)
		if err != nil || len(digest) != sha256.Size {
			return nil, risk.ErrInvalidEvidenceExecution
		}
		plain = binary.BigEndian.AppendUint32(plain, alias.Version)
		plain = append(plain, digest...)
	}
	return c.sealCaptchaPayload(ctx, b, r, plain)
}

func (c recordCipher) openCaptchaWithOriginal(ctx context.Context, b identity.CommandBinding, r risk.CaptchaEvidenceRecord, encoded []byte, intent risk.CaptchaIntentBinding) (risk.CaptchaEvidenceRecord, risk.PreparedCaptchaEvidence, error) {
	var zero risk.PreparedCaptchaEvidence
	if !captchaOriginalMatchesRow(intent, b, r) {
		return risk.CaptchaEvidenceRecord{}, zero, risk.ErrInvalidEvidenceExecution
	}
	r, saved, err := c.openCaptchaPayload(ctx, b, r, encoded)
	if err != nil {
		return risk.CaptchaEvidenceRecord{}, zero, err
	}
	if len(saved.aliases) == 0 {
		return r, zero, nil // Legacy responses have no original proof to restore.
	}
	if saved.intentShape != captchaOriginalIntentShape(intent) || !preparedBy(r.IssuedAt, saved.preparedAt) {
		return risk.CaptchaEvidenceRecord{}, zero, risk.ErrEvidenceUnavailable
	}
	// The authenticated reference parser has already checked this nonce.
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(strings.Split(r.Reference.Reveal(), ".")[2])
	if err != nil || len(nonce) != sha256.Size {
		return risk.CaptchaEvidenceRecord{}, zero, risk.ErrEvidenceUnavailable
	}
	intent.Replay.Keys = saved.aliases
	return r, risk.PreparedCaptchaEvidence{
		Binding: intent, ConfigurationDigest: saved.configurationDigest, ProofDigest: r.ProofDigest,
		Nonce: [32]byte(nonce), Signature: saved.signature, Hostname: r.Hostname,
		PreparedAt: saved.preparedAt, ExpiresAt: r.ExpiresAt,
	}, nil
}

func parseCaptchaResponse(plain []byte) (risk.CaptchaEvidenceRef, retainedCaptchaOriginal, error) {
	var zero retainedCaptchaOriginal
	if len(plain) == 0 || plain[0] != captchaOriginalFormat {
		ref, err := risk.ParseCaptchaEvidenceRef(string(plain))
		if err != nil {
			return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
		}
		return ref, zero, nil
	}
	if len(plain) < 2 {
		return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
	}
	refEnd := 2 + int(plain[1])
	if len(plain) < refEnd+captchaOriginalFixed {
		return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
	}
	ref, err := risk.ParseCaptchaEvidenceRef(string(plain[2:refEnd]))
	if err != nil {
		return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
	}
	fixed := plain[refEnd : refEnd+captchaOriginalFixed]
	count := int(fixed[len(fixed)-1])
	aliases := plain[refEnd+captchaOriginalFixed:]
	if count < 1 || count > 16 || len(aliases) != count*captchaAliasBytes {
		return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
	}
	out := retainedCaptchaOriginal{
		preparedAt:          time.UnixMicro(int64(binary.BigEndian.Uint64(fixed[:8]))).UTC(),
		configurationDigest: [32]byte(fixed[8:40]), signature: [32]byte(fixed[40:72]),
		intentShape: [32]byte(fixed[72:104]), aliases: make([]risk.CaptchaReplayDigest, count),
	}
	if !recordTime(out.preparedAt) || out.configurationDigest == ([32]byte{}) || out.signature == ([32]byte{}) || out.intentShape == ([32]byte{}) {
		return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
	}
	for idx := range out.aliases {
		alias := aliases[idx*captchaAliasBytes : (idx+1)*captchaAliasBytes]
		version := binary.BigEndian.Uint32(alias[:4])
		if version == 0 || idx > 0 && out.aliases[idx-1].Version <= version {
			return risk.CaptchaEvidenceRef{}, zero, risk.ErrEvidenceUnavailable
		}
		out.aliases[idx] = risk.CaptchaReplayDigest{Version: version, Fingerprint: base64.RawURLEncoding.EncodeToString(alias[4:])}
	}
	return ref, out, nil
}

func captchaOriginalMatchesRow(i risk.CaptchaIntentBinding, b identity.CommandBinding, r risk.CaptchaEvidenceRecord) bool {
	f := i.Replay.Flow
	return i.CommandID == string(b.CommandID) && i.KeyVersion == r.KeyVersion && i.IntentDigest == r.IntentDigest &&
		i.PolicyVersion == b.PolicyVersion && f.Tenant == string(b.TenantID) && f.Subject == string(b.UserID) && f.AnonymousFlow == b.AnonymousFlowID
}

func captchaOriginalIntentShape(i risk.CaptchaIntentBinding) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("identity-captcha-original-shape-v2\x00"))
	r, f := i.Replay, i.Replay.Flow
	for _, s := range []string{r.Provider, r.Site, r.APIProfile, r.ConfigurationVersion, string(f.Kind), string(f.Operation),
		f.PreAuthTransaction, f.Session, f.Actor, f.ChallengeID, f.RequestFingerprint} {
		_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		_, _ = h.Write([]byte(s))
	}
	return [32]byte(h.Sum(nil))
}
