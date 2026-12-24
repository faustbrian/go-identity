package passwordpostgres

import (
	"errors"
	"fmt"
	"reflect"

	kernel "github.com/faustbrian/go-identity/postgres"
)

// userAnonymizeCompletionPending marks an absent password checkpoint as the kernel's
// retryable kernel.ErrUserAnonymizeCompletionPending class for the completion
// source, keeping ErrPasswordAnonymizationCheckpointAbsent in the chain. Other errors pass unchanged.
func userAnonymizeCompletionPending(err error) error {
	if errors.Is(err, ErrPasswordAnonymizationCheckpointAbsent) {
		return fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return err
}

// nilPasswordCompletionTx reports a literal or typed nil borrowed
// transaction, so a nil handle is invalid input rather than a panic.
func nilPasswordCompletionTx(tx any) bool {
	if tx == nil {
		return true
	}
	v := reflect.ValueOf(tx)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}
