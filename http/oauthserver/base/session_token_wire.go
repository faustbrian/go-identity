package oauthserverbase

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

const maximumPrivateSessionProof = 16 << 10

func decodeSessionTokenPrepareJSON(decoder *identityhttp.RequestDecoder, request *http.Request) error {
	_, err := identityhttp.DecodeJSON[struct{}](decoder, request)
	return err
}

// sessionTokenWire contains syntax-checked input, not verified authority.
// The selected handler separately owns request admission and native execution.
type sessionTokenWire struct {
	Proof          capability.Proof
	ProofCommandID identity.CommandID
	GrantID        string
}

func (sessionTokenWire) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "oauthserverbase.sessionTokenWire(redacted)")
}

func (sessionTokenWire) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (sessionTokenWire) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

func decodeSessionTokenJSON(decoder *identityhttp.RequestDecoder, request *http.Request) (sessionTokenWire, error) {
	var zero sessionTokenWire
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, request)
	if err != nil {
		return zero, err
	}
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	for name := range fields {
		switch name {
		case "proof", "proof_command_id", "grant_id":
		default:
			return zero, identityhttp.DecodeError{}
		}
	}
	read := func(name string) (string, error) {
		var value string
		raw, present := fields[name]
		if !present || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || value == "" {
			return "", identityhttp.DecodeError{}
		}
		return value, nil
	}
	commandText, err := read("proof_command_id")
	if err != nil {
		return zero, err
	}
	commandID, err := identity.ParseCommandID(commandText)
	if err != nil {
		return zero, identityhttp.DecodeError{}
	}
	grantText, err := read("grant_id")
	if err != nil {
		return zero, err
	}
	grantID, err := identity.ParseSubjectID(grantText)
	if err != nil {
		return zero, identityhttp.DecodeError{}
	}
	proofText, err := read("proof")
	if err != nil {
		return zero, err
	}
	limits := capability.DefaultLimits()
	// Native SessionToken accepts at most 16 KiB of proof custody. Keep this
	// transport ceiling explicit rather than inheriting future default growth.
	limits.MaxTokenBytes = maximumPrivateSessionProof
	if !canonicalPrivateSessionProof([]byte(proofText)) {
		return zero, identityhttp.DecodeError{}
	}
	proof, err := capability.ParseProof(proofText, limits)
	if err != nil {
		return zero, identityhttp.DecodeError{}
	}
	return sessionTokenWire{Proof: proof, ProofCommandID: commandID, GrantID: string(grantID)}, nil
}

func canonicalPrivateSessionProof(text []byte) bool {
	if len(text) == 0 || len(text) > maximumPrivateSessionProof {
		return false
	}
	// ParseProof's strict base64url decoder still permits CR/LF. The private
	// JSON contract requires one canonical opaque token, not alternate text.
	for _, c := range text {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}
