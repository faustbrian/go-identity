package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func nativeMetadata(t testing.TB, fields map[string]string) apikey.Metadata {
	t.Helper()
	value, err := apikey.NewMetadata(fields)
	if err != nil {
		t.Fatal("metadata fixture", err)
	}
	return value
}

func TestMetadataUpdatePreservesCredentialAuthorityAndDistinguishesClear(t *testing.T) {
	_, prior := recordFixture(t)
	prior.Metadata = nativeMetadata(t, map[string]string{"environment": "staging"})
	replacement := nativeMetadata(t, map[string]string{"environment": "production"})
	empty := apikey.Metadata{}
	for _, test := range []struct {
		name     string
		metadata *apikey.Metadata
		want     apikey.Metadata
	}{
		{name: "preserve", want: prior.Metadata},
		{name: "replace", metadata: &replacement, want: replacement},
		{name: "clear", metadata: &empty, want: empty},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := updatedRecord(prior, prior.Name, prior.Grant, test.metadata)
			want := prior
			want.Version++
			want.Metadata = test.want
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("metadata update changed credential authority or lost replacement semantics", err)
			}
		})
	}
}

func TestMetadataRecordEncodingPreservesHistoricalBytes(t *testing.T) {
	c, record := recordFixture(t)
	legacy, err := encodeRecord(record, c)
	if err != nil || bytes.Contains(legacy, []byte(`"Metadata"`)) {
		t.Fatal("empty metadata changed historical record encoding", err)
	}
	record.Metadata = nativeMetadata(t, map[string]string{"environment": "staging", "label": "<customer & automation>"})
	wire, err := encodeRecord(record, c)
	if err != nil || !bytes.Contains(wire, []byte(`"Metadata":{`)) {
		t.Fatal("metadata missing from durable record", err)
	}
	restored, err := decodeRecord(wire, c)
	if err != nil || !reflect.DeepEqual(restored, record) {
		t.Fatal("durable metadata replacement was not preserved", err)
	}
	fields := restored.Metadata.Fields()
	fields["environment"] = "mutated"
	if record.Metadata.Fields()["environment"] != "staging" {
		t.Fatal("stored metadata aliases a returned map")
	}
	for _, bad := range [][]byte{
		bytes.Replace(wire, []byte(`"environment":"staging"`), []byte(`"invalid key":"staging"`), 1),
		bytes.Replace(legacy, []byte(`"Name":`), []byte(`"Metadata":{},"Name":`), 1),
	} {
		if _, err := decodeRecord(bad, c); err == nil {
			t.Fatal("noncanonical or schema-invalid stored metadata accepted")
		}
	}
	restored, err = decodeRecord(legacy, c)
	if err != nil || restored.Metadata != (apikey.Metadata{}) {
		t.Fatal("old records lost empty metadata compatibility", err)
	}
}

func TestMetadataUpdateIntentPreservesHistoricalDigestAndBindsClear(t *testing.T) {
	c, _ := recordFixture(t)
	service := &Service{config: func() ServiceConfig { return ServiceConfig{Configuration: c, PolicyID: "policy", PolicyVersion: 1} }}
	request := apikey.UpdateRequest{KeyID: "key", ExpectedVersion: 1, Name: "automation", Permissions: []string{"invoice.read"}, Network: "192.0.2.44"}
	original, err := service.updateIntent(request)
	if err != nil {
		t.Fatal(err)
	}
	originalFields, _ := original.Fields()
	legacy, err := json.Marshal(struct {
		KeyID           apikey.KeyID
		ExpectedVersion uint64
		OrganizationID  apikey.OrganizationID
		Name            string
		Permissions     []string
		Configuration   apikey.ConfigurationSpec
		PolicyID        string
		PolicyVersion   uint64
		Network         string
	}{request.KeyID, request.ExpectedVersion, request.OrganizationID, request.Name, request.Permissions, c.Spec(), "policy", 1, request.Network})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(legacy)
	historical, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "apikey.update.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}})
	if err != nil {
		t.Fatal(err)
	}
	historicalFields, _ := historical.Fields()
	if !reflect.DeepEqual(originalFields, historicalFields) {
		t.Fatal("nil metadata changed old command intent digest")
	}
	empty := apikey.Metadata{}
	request.Metadata = &empty
	cleared, err := service.updateIntent(request)
	clearedFields, _ := cleared.Fields()
	if err != nil || reflect.DeepEqual(originalFields, clearedFields) {
		t.Fatal("clear metadata intent was confused with preservation", err)
	}
	replacement := nativeMetadata(t, map[string]string{"environment": "staging"})
	request.Metadata = &replacement
	replaced, err := service.updateIntent(request)
	replacedFields, _ := replaced.Fields()
	if err != nil || reflect.DeepEqual(replacedFields, originalFields) || reflect.DeepEqual(replacedFields, clearedFields) {
		t.Fatal("replacement metadata omitted from exact intent", err)
	}
}

func TestMetadataRecordBoundIncludesMaximumGrantAndMetadata(t *testing.T) {
	c, record := recordFixture(t)
	record.Grant = nil
	for i := range 64 {
		record.Grant = append(record.Grant, fmt.Sprintf("%02d%s", i, strings.Repeat("&", 126)))
	}
	fields := map[string]string{}
	for i := range 16 {
		fields[fmt.Sprintf("field%02d", i)] = strings.Repeat("x", 230)
	}
	record.Metadata = nativeMetadata(t, fields)
	wire, err := encodeRecord(record, c)
	if err != nil || len(wire) > maximumRecordBytes {
		t.Fatal("valid maximum grant and metadata exceed durable bound", err)
	}
	restored, err := decodeRecord(wire, c)
	if err != nil || !reflect.DeepEqual(restored, record) {
		t.Fatal("maximum bounded metadata did not survive record persistence", err)
	}
}
