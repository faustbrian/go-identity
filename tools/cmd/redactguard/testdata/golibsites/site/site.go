// Package site encodes a value that holds another golib module's refuser.
package site

import (
	"encoding/json"

	"github.com/faustbrian/go-identity/tools/cmd/redactguard/testdata/golibsites/refuser"
)

// Holder carries the other module's config.
type Holder struct{ Upstream refuser.Config }

// Encode fails at run time, since refuser.Config refuses.
func Encode() ([]byte, error) { return json.Marshal(Holder{}) }
