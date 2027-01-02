package email

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

// validateEmailCaller bounds every caller-supplied collection before any
// owner reads it: groups, attribute names, string, address and set values.
func TestValidateEmailCallerBoundsCollections(t *testing.T) {
	t.Parallel()
	valid := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Tenant: "tenant", Action: "identity.email.address-get",
		Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: "owner", Groups: []authorization.SubjectID{"staff"}},
		Resource: authorization.Resource{Type: "identity.user", ID: "owner", Attributes: authorization.Attributes{"tags": authorization.StringSetValue([]string{"a", "b"})}},
		Environment: authorization.Environment{Time: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC),
			Attributes: authorization.Attributes{"address": authorization.IPValue(netip.MustParseAddr("192.0.2.1"))}},
	}}
	if err := validateEmailCaller("tenant", valid, "identity.email.address-get"); err != nil {
		t.Fatal("a bounded caller was refused", err)
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = "v" + strings.Repeat("x", i)
	}
	for name, change := range map[string]func(*authorization.Request){
		"unknown subject kind": func(r *authorization.Request) { r.Subject.Kind = "robot" },
		"malformed group":      func(r *authorization.Request) { r.Subject.Groups = []authorization.SubjectID{"bad group"} },
		"malformed attribute": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"bad name": authorization.StringValue("x")}
		},
		"missing value": func(r *authorization.Request) { r.Attributes = authorization.Attributes{"absent": {}} },
		"oversized string": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"text": authorization.StringValue(strings.Repeat("x", 4097))}
		},
		"invalid UTF-8 string": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"text": authorization.StringValue("a\xffb")}
		},
		"zoned address": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"ip": authorization.IPValue(netip.MustParseAddr("fe80::1%eth0"))}
		},
		"oversized set": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"set": authorization.StringSetValue(many)}
		},
		"oversized set member": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"set": authorization.StringSetValue([]string{strings.Repeat("x", 4097)})}
		},
		"invalid set member": func(r *authorization.Request) {
			r.Attributes = authorization.Attributes{"set": authorization.StringSetValue([]string{"a\xffb"})}
		},
	} {
		caller := valid.Clone()
		change(&caller.Request)
		if err := validateEmailCaller("tenant", caller, "identity.email.address-get"); err != ErrInvalidVerification {
			t.Errorf("%s: admitted: %v", name, err)
		}
	}
}
