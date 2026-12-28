package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "synthetic dial to https://secret.invalid/path?token=x" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// A request with no response reports only whether it timed out, keeps the
// local profile failure in the chain, and never carries request data.
func TestExerciseTransportErrorClassifiesWithoutRequestData(t *testing.T) {
	for _, c := range []struct {
		err  error
		want error
	}{
		{fmt.Errorf("wrapped: %w", context.DeadlineExceeded), errExerciseTimeout},
		{fmt.Errorf("wrapped: %w", timeoutError{}), errExerciseTimeout},
		{errors.New("synthetic connection refused to https://secret.invalid"), errExerciseTransport},
	} {
		got := exerciseTransportError(c.err)
		if !errors.Is(got, c.want) || !errors.Is(got, errLocalProfile) || strings.Contains(got.Error(), "secret.invalid") {
			t.Fatalf("%v classified as %v", c.err, got)
		}
		if exerciseFailure(got) != got {
			t.Fatal("a classified transport error was not kept")
		}
	}
	if exerciseFailure(nil) != errLocalProfile || exerciseFailure(errors.New("other")) != errLocalProfile {
		t.Fatal("an unclassified failure was not the local profile error")
	}
}
