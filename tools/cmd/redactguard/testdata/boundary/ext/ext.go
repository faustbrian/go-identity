// Package ext stands for a module whose own guard owns its encoders.
package ext

// Signer keeps a key behind an encoder this package declares.
type Signer struct{ key [32]byte }

// MarshalJSON writes nothing of the key; its body is this package's
// concern, not the importer's.
func (*Signer) MarshalJSON() ([]byte, error) { return []byte("{}"), nil }
