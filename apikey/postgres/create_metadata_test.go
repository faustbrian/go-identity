package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func TestCreationMetadataBindsOriginalIntentAndPreservesAbsentFingerprint(t *testing.T) {
	c, _ := recordFixture(t)
	s := &Service{config: func() ServiceConfig { return ServiceConfig{Configuration: c, PolicyID: "policy", PolicyVersion: 1} }}
	r := apikey.CreateRequest{Name: "organization automation", Permissions: []string{"invoice.read"}, ExpiresAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), Network: "192.0.2.1"}
	original, err := s.createIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(struct {
		Name          string
		Permissions   []string
		ExpiresAt     time.Time
		Configuration apikey.ConfigurationSpec
		PolicyID      string
		PolicyVersion uint64
		Network       string
	}{r.Name, r.Permissions, r.ExpiresAt, c.Spec(), "policy", 1, r.Network})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(wire)
	historical, _ := identity.NewRequestIntent([]identity.FeatureField{{Name: "apikey.create.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}})
	fields, _ := original.Fields()
	oldFields, _ := historical.Fields()
	if !reflect.DeepEqual(fields, oldFields) {
		t.Fatal("absent creation metadata changed historical fingerprint")
	}
	empty := apikey.Metadata{}
	r.Metadata = &empty
	explicit, err := s.createIntent(r)
	explicitFields, _ := explicit.Fields()
	if err != nil || reflect.DeepEqual(fields, explicitFields) {
		t.Fatal("explicit metadata was not bound to original intent", err)
	}
	value := nativeMetadata(t, map[string]string{"label": "organization automation"})
	r.Metadata = &value
	populated, err := s.createIntent(r)
	populatedFields, _ := populated.Fields()
	if err != nil || reflect.DeepEqual(explicitFields, populatedFields) {
		t.Fatal("different creation metadata reused original fingerprint", err)
	}
}
