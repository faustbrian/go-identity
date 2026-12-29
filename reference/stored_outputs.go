package reference

import "encoding/json"

// storedPasswordOTPSendOutput is passwordOTPSendOutput without its refusing
// methods. Only the sealed preparation envelope encodes it, and its
// canonical re-encoding decoder reads it; the copy keeps the field names,
// so the sealed bytes are the ones the original type produced.
type storedPasswordOTPSendOutput passwordOTPSendOutput

func encodePasswordOTPSendOutput(o passwordOTPSendOutput) ([]byte, error) {
	return json.Marshal(storedPasswordOTPSendOutput(o))
}

func decodePasswordOTPSendOutput(plain []byte, o *passwordOTPSendOutput) error {
	return decodePasswordOTPSendJSON(plain, (*storedPasswordOTPSendOutput)(o))
}
