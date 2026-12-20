package apikey

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Metadata is an immutable flat string-object profile, never permission or
// credential evidence. It has at most 16 fields, 1..64-byte ASCII token keys,
// control-free UTF-8 values of at most 256 bytes and at most 4096 canonical JSON
// bytes. Nested values are unsupported. Zero is the empty object.
//
// Fields is the explicit projection for authorized management reads and owned
// persistence. Diagnostics and implicit serialization never disclose values;
// applications must not place metadata in logs, labels or authentication claims.
type Metadata struct{ canonical string }

// NewMetadata copies and validates one complete object. Nil is invalid; an
// explicit empty map constructs zero, which a present UpdateRequest.Metadata
// uses to clear fields rather than preserve them.
func NewMetadata(fields map[string]string) (Metadata, error) {
	if fields == nil || len(fields) > 16 {
		return Metadata{}, ErrInvalid
	}
	for key, value := range fields {
		if !metadataKey(key) || len(value) > 256 || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return Metadata{}, ErrInvalid
		}
	}
	if len(fields) == 0 {
		return Metadata{}, nil
	}
	wire, err := json.Marshal(fields)
	if err != nil || len(wire) > 4096 {
		return Metadata{}, ErrInvalid
	}
	return Metadata{canonical: string(wire)}, nil
}

func metadataKey(key string) bool {
	if len(key) == 0 || len(key) > 64 {
		return false
	}
	for _, c := range []byte(key) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// Fields returns a caller-owned nonnil map; changing it cannot change Metadata.
func (m Metadata) Fields() map[string]string {
	fields := make(map[string]string)
	if m.canonical != "" {
		_ = json.Unmarshal([]byte(m.canonical), &fields)
	}
	return fields
}

func (m Metadata) Validate() error {
	if m.canonical == "" {
		return nil
	}
	if len(m.canonical) > 4096 {
		return ErrInvalid
	}
	var fields map[string]string
	if json.Unmarshal([]byte(m.canonical), &fields) != nil {
		return ErrInvalid
	}
	canonical, err := NewMetadata(fields)
	if err != nil || canonical != m {
		return ErrInvalid
	}
	return nil
}

func (Metadata) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikey.Metadata(redacted)"); err != nil {
		return
	}
}
func (Metadata) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
