package session

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"testing"
)

// TestKeyHoldersRefuseText pins that each key holder's text encoding
// answers as its JSON encoding does, refusing where that refuses.
func TestKeyHoldersRefuseText(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		StatelessSessionConfig{},
		StatelessSessionKey{},
	} {
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Errorf("%T has no MarshalText", value)
			continue
		}
		got, gotErr := text.MarshalText()
		want, wantErr := value.(json.Marshaler).MarshalJSON()
		if !bytes.Equal(got, want) || !errors.Is(gotErr, wantErr) {
			t.Errorf("%T MarshalText = %q, %v; MarshalJSON = %q, %v", value, got, gotErr, want, wantErr)
		}
	}
}
