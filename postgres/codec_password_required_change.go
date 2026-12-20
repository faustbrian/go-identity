package postgres

import (
	"bytes"
	"crypto/hmac"

	identity "github.com/faustbrian/go-identity"
)

// Every original input enters the existing keyed claim before hashing. Input
// password and generated verifier use distinct domains; proof/browser preserve
// their original domains across preparation. No plaintext enters the journal.
func encodeRequiredPasswordChangeCustody(c identity.Command, key [32]byte, payload map[string][]byte, input bool) error {
	var material []byte
	var materialErr error
	proofLabel := "required-password-change-proof"
	cookieLabel := "required-password-change-preauth"
	if input {
		password, proof, cookie, ok := c.RequiredPasswordChangeInputCustody()
		if !ok {
			return codecError()
		}
		materialErr = password.Use(func(raw []byte) error {
			var err error
			material, err = commandSecret(key, "required-password-change-input", raw, 1<<20)
			return err
		})
		if materialErr != nil {
			return codecError()
		}
		payload["required_password_change_input"] = cborBytes(material)
		digest, err := proof.CommandDigest(key, proofLabel, 16384)
		if err != nil {
			return codecError()
		}
		payload["required_password_change_proof"] = cborBytes(digest[:])
		raw := []byte(cookie.Token())
		digestCookie, err := commandSecret(key, cookieLabel, raw, 86)
		clear(raw)
		if err != nil {
			return codecError()
		}
		payload["required_password_change_preauth"] = cborBytes(digestCookie)
		return nil
	}
	hash, proof, cookie, ok := c.RequiredPasswordChangeCustody()
	if !ok {
		return codecError()
	}
	raw := []byte(hash)
	material, materialErr = commandSecret(key, "required-password-change-hash", raw, 16384)
	clear(raw)
	if materialErr != nil {
		return codecError()
	}
	payload["required_password_change_hash"] = cborBytes(material)
	digest, err := proof.CommandDigest(key, proofLabel, 16384)
	if err != nil {
		return codecError()
	}
	payload["required_password_change_proof"] = cborBytes(digest[:])
	raw = []byte(cookie.Token())
	digestCookie, err := commandSecret(key, cookieLabel, raw, 86)
	clear(raw)
	if err != nil {
		return codecError()
	}
	payload["required_password_change_preauth"] = cborBytes(digestCookie)
	return nil
}

func sameRequiredPasswordChangeCustody(original, generated identity.Command, key [32]byte) bool {
	a, input := original.RequiredPasswordChangeInputFeature()
	b, output := generated.RequiredPasswordChangeFeature()
	_, proof, browser, before := original.RequiredPasswordChangeInputCustody()
	_, nextProof, nextBrowser, after := generated.RequiredPasswordChangeCustody()
	if !input || !output || !before || !after || a.Binding != b.Binding || a.Operation != b.Operation {
		return false
	}
	first, err := encodeFeature(a, key)
	if err != nil {
		return false
	}
	second, err := encodeFeature(b, key)
	if err != nil || !bytes.Equal(cborMap(first), cborMap(second)) {
		return false
	}
	originalProof, err := proof.CommandDigest(key, "required-password-change-proof", 16384)
	if err != nil {
		return false
	}
	restoredProof, err := nextProof.CommandDigest(key, "required-password-change-proof", 16384)
	return err == nil && hmac.Equal(originalProof[:], restoredProof[:]) && hmac.Equal([]byte(browser.Token()), []byte(nextBrowser.Token()))
}
