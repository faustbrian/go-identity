package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

func TestAdministratorMetadataMethodsRejectAbsentNativeOwner(t *testing.T) {
	var service *Service
	if out, err := service.GetForUser(t.Context(), apikey.AdministrativeGetRequest{}); !errors.Is(err, apikey.ErrInvalid) || out.Record.ID != "" {
		t.Fatal("absent administrator reader produced a record")
	}
	if out, err := service.ListForUser(t.Context(), apikey.AdministrativeListRequest{}); !errors.Is(err, apikey.ErrInvalid) || out.Records != nil || out.NextCursor != "" {
		t.Fatal("absent administrator reader produced a page")
	}
}

func TestAdministratorMetadataCursorBindsActualActorWithoutChangingSelfScope(t *testing.T) {
	original := [32]byte{7}
	if metadataActorCursorScope(original, "owner", "owner") != original {
		t.Fatal("existing self/organization cursor bytes changed")
	}
	scope := metadataActorCursorScope(original, "owner", "administrator-a")
	cursor := encodeMetadataCursor("key-a", scope)
	if _, err := decodeMetadataCursor(cursor, metadataActorCursorScope(original, "owner", "administrator-b")); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("administrator page position crossed actual actors")
	}
}
