package impersonation_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestRequestResultPreservesGrantAndRedactsImplicitOutput(t *testing.T) {
	grant, _ := fixture(t)
	result := impersonation.RequestResult{Grant: grant}
	want := grant.Request().Reason().StorageText()
	if want == "" || result.Grant.Request().Reason().StorageText() != want || result.Grant.ID() != grant.ID() {
		t.Fatal("typed result changed the original grant")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, result), want) {
			t.Fatal("implicit formatting exposed a private request reason")
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), want) {
		t.Fatal("implicit JSON exposed a private request reason", err)
	}
}
