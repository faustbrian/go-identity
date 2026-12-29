package passwordpostgres

import "encoding/json"

// storedPhoneEnrollmentOutput is phoneEnrollmentOutput without its refusing
// methods. Only the sealed preparation envelope encodes it, and its
// canonical re-encoding decoder reads it; the copy keeps the field names,
// so the sealed bytes are the ones the original type produced.
type storedPhoneEnrollmentOutput phoneEnrollmentOutput

func encodePhoneEnrollmentOutput(o phoneEnrollmentOutput) ([]byte, error) {
	return json.Marshal(storedPhoneEnrollmentOutput(o))
}

func decodePhoneEnrollmentOutput(plain []byte, o *phoneEnrollmentOutput) error {
	return decodeKeyedPasswordJSON(plain, (*storedPhoneEnrollmentOutput)(o))
}
