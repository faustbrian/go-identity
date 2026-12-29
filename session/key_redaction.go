package session

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x StatelessSessionConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x StatelessSessionKey) MarshalText() ([]byte, error)    { return x.MarshalJSON() }
