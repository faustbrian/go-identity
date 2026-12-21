package postgres

import identity "github.com/faustbrian/go-identity"

// Every original input remains bound by the existing keyed command owner.
// The hidden capability cannot replace the OTP/browser, nor can a successful
// code precheck replace its original submission. No raw material enters safe
// journal scope; input and generated execution use separate domains.
func encodeEmailOTPResetCustody(command identity.Command, key [32]byte, payload map[string][]byte, input bool) error {
	domain := "email-otp-password-reset"
	hash, proof, code, cookie, generated := command.OTPPasswordResetCustody()
	var material []byte
	if input {
		domain += "-input"
		password, original, submitted, browser, ok := command.OTPPasswordResetInputCustody()
		if !ok {
			return codecError()
		}
		proof, code, cookie = original, submitted, browser
		if err := password.Use(func(raw []byte) error {
			var err error
			material, err = commandSecret(key, domain+"-password", raw, 1<<20)
			return err
		}); err != nil {
			return codecError()
		}
	} else {
		if !generated {
			return codecError()
		}
		raw := []byte(hash.String())
		var err error
		material, err = commandSecret(key, domain+"-hash", raw, 16384)
		clear(raw)
		if err != nil {
			return codecError()
		}
	}
	proofDigest, err := proof.CommandDigest(key, domain+"-proof", 4096)
	if err != nil {
		return codecError()
	}
	codeDigest, err := code.CommandDigest(key, domain+"-code")
	if err != nil {
		return codecError()
	}
	raw := []byte(cookie.Token())
	cookieDigest, err := commandSecret(key, domain+"-flow-cookie", raw, 86)
	clear(raw)
	if err != nil {
		return codecError()
	}
	payload[domain+"-material"] = cborBytes(material)
	payload[domain+"-proof"] = cborBytes(proofDigest[:])
	payload[domain+"-code"] = cborBytes(codeDigest[:])
	payload[domain+"-flow-cookie"] = cborBytes(cookieDigest)
	return nil
}
