package sessionhttp_test

import (
	"context"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// A committed admin command whose projection was withheld after commit,
// because the caller's deadline passed or redaction failed, is still
// answered as committed: 200 with the command and no user.
func TestAdminCommittedOutcomeSurvivesWithheldProjection(t *testing.T) {
	type answer struct {
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		User          *json.RawMessage   `json:"user"`
		Error         string             `json:"error"`
	}
	check := func(t *testing.T, code int, body []byte) {
		t.Helper()
		var out answer
		if code != 200 || json.Unmarshal(body, &out) != nil || out.CommitOutcome != "committed" || out.CommandID != adminStatusCommand || out.User != nil || out.Error != "" {
			t.Fatal("committed outcome reported as failed or disclosed", code, string(body))
		}
	}
	for name, err := range map[string]error{"deadline": context.DeadlineExceeded, "cancelled": context.Canceled, "withheld without error": nil} {
		t.Run("create "+name, func(t *testing.T) {
			_, _, c := adminStatusFixture(t)
			port := &adminCreatePort{result: identity.UserCreateResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted}, err: err}
			c.Ban, c.Unban, c.Create, c.Creation = false, false, true, port
			h, _ := adminStatusHandler(t, c)
			w := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", `{"schemaVersion":1,"fields":[]}`))
			check(t, w.Code, w.Body.Bytes())
		})
		t.Run("update "+name, func(t *testing.T) {
			_, _, c := adminStatusFixture(t)
			port := &adminUpdatePort{result: identity.UserUpdateAdminResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted}, err: err}
			c.Ban, c.Unban, c.UpdateAdmin, c.Update = false, false, true, port
			h, _ := adminStatusHandler(t, c)
			w := serveAdminStatus(t, h, suspensionRequest("/v1/user/update-admin", `{"userID":"target-user","expectedVersion":2,"fields":[{"name":"display_tag","kind":"string","value":"vip"}]}`))
			check(t, w.Code, w.Body.Bytes())
		})
	}
}

// A committed result whose projection fails validation is still committed;
// the invalid user is omitted, never shown and never reported as "none".
func TestAdminCommittedOutcomeOmitsAnInvalidProjection(t *testing.T) {
	check := func(t *testing.T, code int, body []byte) {
		t.Helper()
		var out struct {
			CommitOutcome string           `json:"commitOutcome"`
			User          *json.RawMessage `json:"user"`
		}
		if code != 200 || json.Unmarshal(body, &out) != nil || out.CommitOutcome != "committed" || out.User != nil {
			t.Fatal("invalid committed projection disclosed or reported as failed", code, string(body))
		}
	}
	t.Run("create with a non-initial version", func(t *testing.T) {
		_, _, c := adminStatusFixture(t)
		port := &adminCreatePort{result: identity.UserCreateResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted, User: identity.User{ID: "derived-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 2}}}
		c.Ban, c.Unban, c.Create, c.Creation = false, false, true, port
		h, _ := adminStatusHandler(t, c)
		w := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", `{"schemaVersion":1,"fields":[]}`))
		check(t, w.Code, w.Body.Bytes())
	})
	t.Run("update with an unexpected version", func(t *testing.T) {
		_, _, c := adminStatusFixture(t)
		port := &adminUpdatePort{result: identity.UserUpdateAdminResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted, User: identity.User{ID: "target-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 9}}}
		c.Ban, c.Unban, c.UpdateAdmin, c.Update = false, false, true, port
		h, _ := adminStatusHandler(t, c)
		w := serveAdminStatus(t, h, suspensionRequest("/v1/user/update-admin", `{"userID":"target-user","expectedVersion":2,"fields":[{"name":"display_tag","kind":"string","value":"vip"}]}`))
		check(t, w.Code, w.Body.Bytes())
	})
}
