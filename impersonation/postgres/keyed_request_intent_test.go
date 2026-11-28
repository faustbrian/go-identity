package impersonationpostgres

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestKeyedGrantRequestIntentFreezesAllRequestedInputs(t *testing.T) {
	reason, err := impersonation.NewReason("private synthetic case reason")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := impersonation.NewScope([]string{"profile.read", "address.read"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := impersonation.NewPolicyWithQuorum("support", 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	input := KeyedRequestInput{Target: "target", Scope: scope, Reason: reason, Duration: 2 * time.Minute, RequiredApprovals: 2, Network: "192.0.2.1"}
	original, err := keyedRequestIntent("composition", policy, input)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := original.Fields()
	for _, field := range fields {
		if field.Value.Text == reason.StorageText() || string(field.Value.Bytes) == reason.StorageText() {
			t.Fatal("private reason was copied into the correlation fields")
		}
	}
	changedReason, _ := impersonation.NewReason("a different synthetic case reason")
	changedScope, _ := impersonation.NewScope([]string{"profile.read", "address.write"})
	for _, tc := range []struct {
		name   string
		change func(*KeyedRequestInput)
	}{
		{"target", func(p *KeyedRequestInput) { p.Target = "another-target" }},
		{"scope", func(p *KeyedRequestInput) { p.Scope = changedScope }},
		{"reason", func(p *KeyedRequestInput) { p.Reason = changedReason }},
		{"duration-including-subsecond", func(p *KeyedRequestInput) { p.Duration++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := input
			tc.change(&changed)
			intent, err := keyedRequestIntent("composition", policy, changed)
			if err != nil {
				t.Fatal(err)
			}
			changedFields, _ := intent.Fields()
			if reflect.DeepEqual(fields, changedFields) {
				t.Fatal("different intent retained the original correlation")
			}
		})
	}
	retry := input
	retry.Network = "192.0.2.2"
	retry.Scope, _ = impersonation.NewScope([]string{"address.read", "profile.read"})
	same, err := keyedRequestIntent("composition", policy, retry)
	sameFields, _ := same.Fields()
	if err != nil || !reflect.DeepEqual(fields, sameFields) {
		t.Fatal("equivalent intent changed due to permission ordering or request network", err)
	}
	retry.RequiredApprovals++
	if _, err := keyedRequestIntent("composition", policy, retry); err == nil {
		t.Fatal("caller-selected quorum was accepted instead of configured policy")
	}
	permissions := make([]string, 64)
	for i := range permissions {
		permissions[i] = "project.read-" + strconv.Itoa(i)
	}
	retry = input
	retry.Scope, _ = impersonation.NewScope(permissions)
	if _, err := keyedRequestIntent("composition", policy, retry); err != nil {
		t.Fatal("valid maximum scope cannot be correlated", err)
	}
}
