// Package refuser stands for another golib module with a refusing type.
package refuser

import "errors"

// Config refuses JSON, as go-oauth-server's and go-capability's do.
type Config struct{ Key string }

// MarshalJSON refuses.
func (Config) MarshalJSON() ([]byte, error) { return nil, errors.New("refused") }
