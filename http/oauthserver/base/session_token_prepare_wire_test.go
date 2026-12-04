package oauthserverbase

import "testing"

func TestDecodeSessionTokenPrepareHasNoPolicySelectors(t *testing.T) {
	decoder := sessionTokenWireDecoder(t)
	for _, test := range []struct {
		label, body string
		ok          bool
	}{
		{label: "ordinary empty request", body: " { } ", ok: true},
		{label: "missing request", body: ""},
		{label: "no client selector", body: `{"client_id":"configured-client"}`},
		{label: "no scope selector", body: `{"scope":"profile"}`},
	} {
		t.Run(test.label, func(t *testing.T) {
			err := decodeSessionTokenPrepareJSON(decoder, sessionTokenWireRequest(test.body))
			if (err == nil) != test.ok {
				t.Fatal("private preparation did not retain its closed request shape", err)
			}
		})
	}
}
