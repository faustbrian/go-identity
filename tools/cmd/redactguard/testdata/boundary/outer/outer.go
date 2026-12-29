// Package outer holds a value whose encoder another package declares.
package outer

import "github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/boundary/ext"

// Config reaches ext.Signer's key only through ext's own encoder.
type Config struct{ Signer *ext.Signer }
