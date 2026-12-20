package apikey_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

func TestMetadataOwnsBoundedCanonicalFieldsAndRedacts(t *testing.T) {
	fields := map[string]string{"label": "nightly billing", "cost_center": "engineering"}
	metadata, err := apikey.NewMetadata(fields)
	if err != nil || metadata.Validate() != nil {
		t.Fatal("bounded flat metadata rejected", err)
	}
	fields["label"] = "mutated"
	copy := metadata.Fields()
	if copy["label"] != "nightly billing" {
		t.Fatal("constructor retained mutable input")
	}
	copy["label"] = "also mutated"
	if metadata.Fields()["label"] != "nightly billing" {
		t.Fatal("projection retained mutable output")
	}
	equal, err := apikey.NewMetadata(map[string]string{"cost_center": "engineering", "label": "nightly billing"})
	if err != nil || equal != metadata {
		t.Fatal("equal field order changed immutable metadata")
	}
	for _, value := range []any{metadata, &metadata} {
		if !strings.Contains(fmt.Sprintf("%#v", value), "redacted") || strings.Contains(fmt.Sprintf("%#v", value), "billing") {
			t.Fatal("metadata diagnostics disclosed fields")
		}
		if _, err := json.Marshal(value); !errors.Is(err, apikey.ErrDisclosure) {
			t.Fatal("metadata implicitly serialized")
		}
	}
	empty, err := apikey.NewMetadata(map[string]string{})
	if err != nil || empty != (apikey.Metadata{}) || len(empty.Fields()) != 0 || empty.Validate() != nil {
		t.Fatal("explicit clear is not canonical zero")
	}
}

func TestMetadataRejectsUnboundedOrNonFlatSchema(t *testing.T) {
	tooMany := map[string]string{}
	for i := range 17 {
		tooMany[fmt.Sprintf("field%d", i)] = "value"
	}
	escapedTooLarge := map[string]string{}
	for i := range 16 {
		escapedTooLarge[fmt.Sprintf("field%d", i)] = strings.Repeat("<", 256)
	}
	for _, fields := range []map[string]string{nil, {"": "value"}, {"invalid key": "value"}, {"é": "value"}, {strings.Repeat("k", 65): "value"}, {"label": strings.Repeat("v", 257)}, {"label": "line\nbreak"}, {"label": string([]byte{0xff})}, tooMany, escapedTooLarge} {
		if _, err := apikey.NewMetadata(fields); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("invalid bounded metadata accepted")
		}
	}
}

func TestUpdateMetadataPresenceRetainsOriginalReplacementContract(t *testing.T) {
	r := updateRequest(t)
	metadata, err := apikey.NewMetadata(map[string]string{"label": "nightly"})
	if err != nil {
		t.Fatal(err)
	}
	r.Metadata = &metadata
	if err := r.Validate(); err != nil {
		t.Fatal("explicit metadata replacement rejected", err)
	}
	r.Metadata = &apikey.Metadata{}
	if err := r.Validate(); err != nil {
		t.Fatal("explicit metadata clear rejected", err)
	}
	r.Permissions = nil
	if !errors.Is(r.Validate(), apikey.ErrInvalid) {
		t.Fatal("metadata update bypassed explicit grant")
	}
}
