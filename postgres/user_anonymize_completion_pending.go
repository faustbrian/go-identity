package postgres

import "errors"

// ErrUserAnonymizeCompletionPending is the one retryable class for "this
// consumer has recorded no completion for the admitted generation yet". Every
// UserAnonymize*CompletionSource wraps it, so errors.Is matches, whenever its
// native store holds no acknowledgement; a source may also keep its own
// sentinel in the same chain. The kernel owner applications return a source
// error unchanged from Apply, so callers retry later on this class; Status
// reads only the recorded application and never calls the source.
// It never proves drained data, and malformed input, cancellation and
// unavailable storage keep their own typed errors.
var ErrUserAnonymizeCompletionPending = errors.New("identity/postgres: user anonymization completion pending")
