package passwordpostgres

import (
	"errors"
	"fmt"
	"reflect"
	"slices"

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
	nillable := []reflect.Kind{reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice}
	return slices.Contains(nillable, v.Kind()) && v.IsNil()
}
