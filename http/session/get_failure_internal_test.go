package sessionhttp

import "testing"

func TestGetFailureErrorNamesOnlyItsCode(t *testing.T) {
	if got := (getFailure{status: 421, code: "misdirected_request", retry: 3}).Error(); got != "sessionhttp: misdirected_request" {
		t.Fatalf("getFailure.Error() = %q", got)
	}
}
