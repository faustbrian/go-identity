package postgres

import (
	"github.com/faustbrian/go-identity/delivery"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x EnqueueCommandRequest) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x EnqueueConfig) MarshalText() ([]byte, error)         { return x.MarshalJSON() }
func (x ReceiptKeyProfile) MarshalText() ([]byte, error)     { return x.MarshalJSON() }
func (keyedAdmission) MarshalJSON() ([]byte, error)          { return nil, delivery.ErrSerializationForbidden }
func (x keyedAdmission) MarshalText() ([]byte, error)        { return x.MarshalJSON() }
func (payloadCodec) MarshalJSON() ([]byte, error)            { return nil, delivery.ErrSerializationForbidden }
func (x payloadCodec) MarshalText() ([]byte, error)          { return x.MarshalJSON() }
