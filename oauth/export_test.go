package oauth

import "context"

// SetCancellationCheckpointForTest replaces the cancellation checkpoint for
// one test and returns the restore function.
func SetCancellationCheckpointForTest(f func(context.Context, string)) func() {
	old := cancellationCheckpoint
	cancellationCheckpoint = f
	return func() { cancellationCheckpoint = old }
}
