package mfapostgres

import "encoding/json"

// The outputs below are sealed into their preparation envelopes as JSON.
// Each output type refuses implicit JSON so nothing else writes its codes
// or keys, so each is encoded, and decoded through the canonical
// re-encoding decoder, as a defined copy without the refusing methods.
// The copies keep the field names and tags, so the sealed bytes are the
// ones the original types produced before they refused JSON.

type storedTOTPEnrollmentOutput totpEnrollmentOutput

type storedRecoveryRegenerationOutput recoveryRegenerationOutput

type storedTOTPURIOutput totpURIOutput

// storedFactorUpdateOutput mirrors factorUpdateOutput field for field, with
// the replacement enrollment stored through its own copy.
type storedFactorUpdateOutput struct {
	Schema      uint32
	Generation  uint64
	Risk        enrollmentStoredRisk
	Replacement *storedTOTPEnrollmentOutput `json:",omitempty"`
}

func encodeTOTPEnrollmentOutput(o totpEnrollmentOutput) ([]byte, error) {
	return json.Marshal(storedTOTPEnrollmentOutput(o))
}

func encodeFactorUpdateOutput(o factorUpdateOutput) ([]byte, error) {
	stored := storedFactorUpdateOutput{Schema: o.Schema, Generation: o.Generation, Risk: o.Risk}
	if o.Replacement != nil {
		replacement := storedTOTPEnrollmentOutput(*o.Replacement)
		stored.Replacement = &replacement
	}
	return json.Marshal(stored)
}

func encodeRecoveryRegenerationOutput(o recoveryRegenerationOutput) ([]byte, error) {
	return json.Marshal(storedRecoveryRegenerationOutput(o))
}

func encodeTOTPURIOutput(o totpURIOutput) ([]byte, error) {
	return json.Marshal(storedTOTPURIOutput(o))
}

func decodeFactorUpdateOutput(plain []byte, o *factorUpdateOutput) error {
	var stored storedFactorUpdateOutput
	if err := decodeEnrollmentJSON(plain, &stored); err != nil {
		return err
	}
	*o = factorUpdateOutput{Schema: stored.Schema, Generation: stored.Generation, Risk: stored.Risk}
	if stored.Replacement != nil {
		replacement := totpEnrollmentOutput(*stored.Replacement)
		o.Replacement = &replacement
	}
	return nil
}

func decodeTOTPEnrollmentOutput(plain []byte, o *totpEnrollmentOutput) error {
	return decodeEnrollmentJSON(plain, (*storedTOTPEnrollmentOutput)(o))
}

func decodeRecoveryRegenerationOutput(plain []byte, o *recoveryRegenerationOutput) error {
	return decodeEnrollmentJSON(plain, (*storedRecoveryRegenerationOutput)(o))
}

func decodeTOTPURIOutput(plain []byte, o *totpURIOutput) error {
	return decodeEnrollmentJSON(plain, (*storedTOTPURIOutput)(o))
}
