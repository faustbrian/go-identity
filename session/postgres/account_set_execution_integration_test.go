//go:build integration

package postgres

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testNativeAccountSet(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, service SessionServiceConfig, csrfKey session.CSRFKey, makeStrict, makeSecond func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	owners := newM38TransferGenerationCustody(t, execution, service.Validation.Audience)
	containerKey, err := session.NewDigestKey(17, []byte("independent-test-container-key-0001"))
	if err != nil {
		t.Fatal(err)
	}
	maximum, err := session.NewMaximumSessionsPolicy(2)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://identity.example.test"
	config := AccountSetExecutorConfig{Execution: execution, Sessions: service, Origin: origin, ContainerLifetime: time.Hour,
		ContainerKeys: []session.DigestKey{containerKey}, CSRFKeys: []session.CSRFKey{csrfKey}, MaximumSessions: maximum, Counters: owners.Counters, RequestKeys: owners.RequestKeys}
	serviceOwner, err := NewAccountSetExecutor(pool, config)
	if err != nil {
		t.Fatal("compose native account sets", err)
	}
	get, original, csrf := makeStrict(t)
	originalSpec, err := original.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	custody, err := session.NewSessionSetCredential()
	if err != nil {
		t.Fatal(err)
	}
	key := func(t *testing.T, name string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte("m38-native-account-set-" + name))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	browser := AccountSetBrowser{Scope: session.SessionSetScope{ContainerID: "m38-test-container-01", TenantID: get.TenantID, Origin: origin, Audience: service.Validation.Audience},
		Credential: custody, Network: netip.MustParseAddr("192.0.2.86")}
	joining := AccountSetMemberRequest{Session: get, CSRF: csrf}
	assertBoundEnrollmentDenied := func(t *testing.T, request EnrollAccountSetRequest, want error) {
		t.Helper()
		out, err := serviceOwner.Enroll(ctx, request)
		if !errors.Is(err, want) || !reflect.DeepEqual(out, AccountSetResult{}) {
			t.Fatal("bound enrollment denial returned authority or historical metadata", err)
		}
	}
	req := EnrollAccountSetRequest{Browser: browser, Joining: joining, ExpectedJoiningSessionID: originalSpec.SessionID,
		IdempotencyKey: key(t, "enrollment-1")}
	t.Run("first enrollment cannot name a current original", func(t *testing.T) {
		invalid := req
		invalid.ExpectedCurrentSessionID = originalSpec.SessionID
		assertBoundEnrollmentDenied(t, invalid, session.ErrInvalidInput)
	})
	t.Run("named joining original still requires its cookie", func(t *testing.T) {
		missing := req
		missing.Joining.Session = session.GetRequest{}
		assertBoundEnrollmentDenied(t, missing, session.ErrSessionSetForbidden)
	})
	bad := req
	bad.Joining.CSRF = session.CSRFToken{}
	if out, err := serviceOwner.Enroll(ctx, bad); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing original CSRF admitted enrollment", err)
	}
	got, err := serviceOwner.Enroll(ctx, req)
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted || got.Replayed || got.Receipt.Feature == nil || got.Receipt.Feature.AfterVersion != 1 {
		t.Fatal("first original session did not commit one enrollment", got.Receipt.Outcome, err)
	}
	set, err := got.Set.Bindings()
	if err != nil || len(set.Members) != 1 || set.ActiveSessionID != originalSpec.SessionID || set.Members[0].FamilyID != originalSpec.FamilyID {
		t.Fatal("enrollment changed the original session/family or lost its locator", err)
	}
	restart, err := NewAccountSetExecutor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := restart.Enroll(ctx, req)
	if err != nil || !replay.Replayed || replay.Receipt.Binding != got.Receipt.Binding || replay.Set != (session.SessionSet{}) || replay.Session != (session.Session{}) || !replay.ExpiresAt.IsZero() {
		t.Fatal("restart failed to recover original metadata or returned session material", err)
	}
	t.Run("unnamed first enrollment preserves the original receipt", func(t *testing.T) {
		unnamed := req
		unnamed.ExpectedJoiningSessionID = ""
		out, err := restart.Enroll(ctx, unnamed)
		if err != nil || !out.Replayed || !reflect.DeepEqual(out.Receipt, got.Receipt) || out.Set != (session.SessionSet{}) ||
			out.Session != (session.Session{}) || !out.ExpiresAt.IsZero() {
			t.Fatal("omitting the optional joining locator changed the original enrollment", err)
		}
	})
	secondGet, secondOriginal, secondCSRF := makeSecond(t)
	second, specErr := secondOriginal.Session.Bindings()
	if specErr != nil || second.UserID == originalSpec.UserID || second.FamilyID == originalSpec.FamilyID {
		t.Fatal("second original is not an independent account", specErr)
	}
	secondInput := AccountSetMemberRequest{Session: secondGet, CSRF: secondCSRF}
	add := EnrollAccountSetRequest{Browser: browser, Current: joining, Joining: secondInput, ExpectedSetVersion: 1,
		ExpectedJoiningSessionID: second.SessionID, ExpectedCurrentSessionID: originalSpec.SessionID, IdempotencyKey: key(t, "enrollment-2")}
	t.Run("named enrollment requires each matching authenticated original", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			change func(*EnrollAccountSetRequest)
		}{
			{"joining mismatch", func(r *EnrollAccountSetRequest) { r.ExpectedJoiningSessionID = originalSpec.SessionID }},
			{"current mismatch", func(r *EnrollAccountSetRequest) { r.ExpectedCurrentSessionID = second.SessionID }},
			{"missing joining cookie", func(r *EnrollAccountSetRequest) { r.Joining.Session = session.GetRequest{} }},
			{"missing current cookie", func(r *EnrollAccountSetRequest) { r.Current.Session = session.GetRequest{} }},
			{"missing joining synchronizer", func(r *EnrollAccountSetRequest) { r.Joining.CSRF = session.CSRFToken{} }},
			{"missing current synchronizer", func(r *EnrollAccountSetRequest) { r.Current.CSRF = session.CSRFToken{} }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				denied := add
				denied.IdempotencyKey = key(t, "enrollment-denied-"+strings.ReplaceAll(tc.name, " ", "-"))
				tc.change(&denied)
				assertBoundEnrollmentDenied(t, denied, session.ErrSessionSetForbidden)
			})
		}
	})
	t.Run("enrollment locators must be canonical", func(t *testing.T) {
		for _, tc := range []struct{ name, id string }{
			{"space", " "}, {"control", "session\n"}, {"non-ASCII", "session-\u00e4"}, {"overlong", strings.Repeat("a", 129)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				joiningID := add
				joiningID.ExpectedJoiningSessionID = tc.id
				joiningID.IdempotencyKey = key(t, "enrollment-invalid-joining-"+tc.name)
				assertBoundEnrollmentDenied(t, joiningID, session.ErrInvalidInput)
				currentID := add
				currentID.ExpectedCurrentSessionID = tc.id
				currentID.IdempotencyKey = key(t, "enrollment-invalid-current-"+tc.name)
				assertBoundEnrollmentDenied(t, currentID, session.ErrInvalidInput)
			})
		}
	})
	added, err := serviceOwner.Enroll(ctx, add)
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted || added.Receipt.Feature == nil || added.Receipt.Feature.AfterVersion != 2 {
		t.Fatal("second original did not commit enrollment", added.Receipt.Outcome, err)
	}
	members, err := added.Set.Bindings()
	if err != nil || len(members.Members) != 2 || members.ActiveSessionID != originalSpec.SessionID || !added.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatal("adding another member changed the active account or original deadline", err)
	}
	t.Run("lost enrollment delivery recovers only the original retained slot", func(t *testing.T) {
		assertCustody := func(t *testing.T, input AccountSetMemberRequest, want session.Session) {
			t.Helper()
			wantSpec, err := want.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			var wantSlot uint8
			for _, member := range members.Members {
				if member.SessionID == wantSpec.SessionID {
					wantSlot = member.Slot
				}
			}
			for attempt := 0; attempt < 2; attempt++ {
				started := restart.config.Execution.Clock.Now()
				out, err := restart.ReadMemberCustody(ctx, browser, wantSpec.SessionID, input)
				finished := restart.config.Execution.Clock.Now()
				if err != nil || wantSlot == 0 || out.Slot != wantSlot || !reflect.DeepEqual(out.Session, want) ||
					!equalAccountSets(out.Set, added.Set) || !out.ExpiresAt.Equal(got.ExpiresAt) {
					t.Fatal("read recovery replaced an original mapping, session or absolute deadline", err)
				}
				if !out.AdmissionExpiresAt.After(started) || out.AdmissionExpiresAt.After(finished.Add(20*time.Second)) {
					t.Fatal("read recovery dropped or renewed the original primary acceptance window")
				}
			}
		}
		assertCustody(t, joining, original.Session)
		assertCustody(t, secondInput, secondOriginal.Session)
		assertDenied := func(t *testing.T, b AccountSetBrowser, expected string, input AccountSetMemberRequest, want error) {
			t.Helper()
			out, err := restart.ReadMemberCustody(ctx, b, expected, input)
			if !errors.Is(err, want) || !reflect.DeepEqual(out, AccountSetMemberCustody{}) {
				t.Fatal("denied recovery disclosed custody or lost its typed error", err)
			}
		}
		for _, tc := range []struct {
			name   string
			change func(*AccountSetMemberRequest)
		}{
			{"missing original cookie", func(r *AccountSetMemberRequest) { r.Session = session.GetRequest{} }},
			{"another original cookie", func(r *AccountSetMemberRequest) { r.Session = secondGet }},
			{"missing synchronizer", func(r *AccountSetMemberRequest) { r.CSRF = session.CSRFToken{} }},
			{"another original synchronizer", func(r *AccountSetMemberRequest) { r.CSRF = secondCSRF }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := joining
				tc.change(&input)
				assertDenied(t, browser, originalSpec.SessionID, input, session.ErrSessionSetForbidden)
			})
		}
		assertDenied(t, browser, second.SessionID, joining, session.ErrSessionSetForbidden)
		assertDenied(t, browser, "", joining, session.ErrInvalidInput)
		wrongCustody, err := session.NewSessionSetCredential()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			change func(*AccountSetBrowser)
			want   error
		}{
			{"missing browser credential", func(b *AccountSetBrowser) { b.Credential = session.SessionSetCredential{} }, session.ErrSessionSetForbidden},
			{"wrong browser credential", func(b *AccountSetBrowser) { b.Credential = wrongCustody }, session.ErrSessionSetForbidden},
			{"another tenant", func(b *AccountSetBrowser) { b.Scope.TenantID = "another-tenant" }, session.ErrSessionSetForbidden},
			{"another origin", func(b *AccountSetBrowser) { b.Scope.Origin = "https://another.example.test" }, session.ErrInvalidInput},
			{"another audience", func(b *AccountSetBrowser) { b.Scope.Audience = "another-audience" }, session.ErrInvalidInput},
		} {
			t.Run(tc.name, func(t *testing.T) {
				other := browser
				tc.change(&other)
				assertDenied(t, other, originalSpec.SessionID, joining, tc.want)
			})
		}
		// A historical enrollment receipt still does not deliver credentials or
		// authorize recovery without the independently retained original cookie.
		historical, err := restart.Enroll(ctx, add)
		if err != nil || !historical.Replayed || historical.Session != (session.Session{}) || historical.Set != (session.SessionSet{}) || !historical.ExpiresAt.IsZero() {
			t.Fatal("receipt recovery returned original authentication material", err)
		}
		assertDenied(t, browser, second.SessionID, AccountSetMemberRequest{CSRF: secondCSRF}, session.ErrSessionSetForbidden)
		assertCustody(t, joining, original.Session)
		assertCustody(t, secondInput, secondOriginal.Session)
	})
	t.Run("enrollment locator mismatch suppresses historical receipts", func(t *testing.T) {
		wrongFirst := req
		wrongFirst.ExpectedJoiningSessionID = second.SessionID
		assertBoundEnrollmentDenied(t, wrongFirst, session.ErrSessionSetForbidden)
		wrongJoining := add
		wrongJoining.ExpectedJoiningSessionID = originalSpec.SessionID
		assertBoundEnrollmentDenied(t, wrongJoining, session.ErrSessionSetForbidden)
		wrongCurrent := add
		wrongCurrent.ExpectedCurrentSessionID = second.SessionID
		assertBoundEnrollmentDenied(t, wrongCurrent, session.ErrSessionSetForbidden)
	})
	t.Run("unnamed later enrollment preserves the original receipt", func(t *testing.T) {
		unnamed := add
		unnamed.ExpectedJoiningSessionID, unnamed.ExpectedCurrentSessionID = "", ""
		out, err := restart.Enroll(ctx, unnamed)
		if err != nil || !out.Replayed || !reflect.DeepEqual(out.Receipt, added.Receipt) || out.Set != (session.SessionSet{}) ||
			out.Session != (session.Session{}) || !out.ExpiresAt.IsZero() {
			t.Fatal("omitting the optional locators changed the original enrollment", err)
		}
	})
	choose := SelectAccountSetRequest{Browser: browser, Current: joining, Target: secondInput, ExpectedCurrentSessionID: originalSpec.SessionID,
		Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: second.SessionID, ExpectedSetVersion: 2, IdempotencyKey: key(t, "selection-1")}}
	assertBoundCallerDenied := func(t *testing.T, request SelectAccountSetRequest, want error) {
		t.Helper()
		type durableState struct {
			active, version string
			effects, keys   int
		}
		readState := func() durableState {
			t.Helper()
			var state durableState
			if err := pool.Raw().QueryRow(ctx, `SELECT active_session_id,set_version::text,
 (SELECT count(*) FROM session_store.session_account_set_effects WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1)
 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`,
				string(get.TenantID), browser.Scope.ContainerID).Scan(&state.active, &state.version, &state.effects, &state.keys); err != nil {
				t.Fatal(err)
			}
			return state
		}
		before := readState()
		out, err := restart.SelectActive(ctx, request)
		after := readState()
		if !errors.Is(err, want) || !reflect.DeepEqual(out, AccountSetResult{}) {
			t.Error("bound caller denial returned selection material or historical metadata", err)
		}
		if after != before {
			t.Error("bound caller denial changed the active pointer, effect count or request admission")
		}
	}
	t.Run("bound caller mismatch denies fresh selection without admission", func(t *testing.T) {
		mismatch := choose
		mismatch.ExpectedCurrentSessionID = second.SessionID
		mismatch.Selection.IdempotencyKey = key(t, "caller-mismatch-fresh")
		assertBoundCallerDenied(t, mismatch, session.ErrSessionSetForbidden)
	})
	t.Run("bound caller identifier must be canonical", func(t *testing.T) {
		for _, tc := range []struct{ name, id string }{
			{"space", " "}, {"control", "session\n"}, {"non-ASCII", "session-\u00e4"}, {"overlong", strings.Repeat("a", 129)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				invalid := choose
				invalid.ExpectedCurrentSessionID = tc.id
				invalid.Selection.IdempotencyKey = key(t, "caller-invalid-"+tc.name)
				assertBoundCallerDenied(t, invalid, session.ErrInvalidInput)
			})
		}
	})
	wrong := choose
	wrong.Target.CSRF = csrf
	if out, err := serviceOwner.SelectActive(ctx, wrong); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("source synchronizer authorized the distinct target", err)
	}
	selected, err := serviceOwner.SelectActive(ctx, choose)
	if err != nil || selected.Receipt.Outcome != identity.CommitOutcomeCommitted || selected.Receipt.Feature == nil ||
		selected.Receipt.Feature.BeforeVersion != 2 || selected.Receipt.Feature.AfterVersion != 3 || !selected.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatal("cross-user selection did not commit the next version at the original deadline", selected.Receipt.Outcome, err)
	}
	selectedSpec, err := selected.Session.Bindings()
	if err != nil || selectedSpec.SessionID != second.SessionID || selectedSpec.UserID != second.UserID || selectedSpec.FamilyID != second.FamilyID {
		t.Fatal("selection returned a new or unrelated target", err)
	}
	oldSelection, err := restart.SelectActive(ctx, choose)
	if err != nil || !oldSelection.Replayed || oldSelection.Receipt.Binding != selected.Receipt.Binding || oldSelection.Session != (session.Session{}) || oldSelection.Set != (session.SessionSet{}) {
		t.Fatal("retry followed the current pointer instead of the original actor/command", err)
	}
	t.Run("bound caller mismatch suppresses historical receipt", func(t *testing.T) {
		mismatch := choose
		mismatch.ExpectedCurrentSessionID = second.SessionID
		assertBoundCallerDenied(t, mismatch, session.ErrSessionSetForbidden)
	})
	stale := SelectAccountSetRequest{Browser: browser, Current: secondInput, Target: joining,
		Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: originalSpec.SessionID, ExpectedSetVersion: 2, IdempotencyKey: key(t, "stale-selection")}}
	if out, err := restart.SelectActive(ctx, stale); !errors.Is(err, session.ErrSessionSetConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a stale set version displaced the current account", err)
	}
	noOp := SelectAccountSetRequest{Browser: browser, Current: secondInput, Target: secondInput,
		Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: second.SessionID, ExpectedSetVersion: 3, IdempotencyKey: key(t, "selection-noop")}}
	unchanged, err := restart.SelectActive(ctx, noOp)
	if err != nil || unchanged.Receipt.Outcome != identity.CommitOutcomeCommitted || unchanged.Receipt.Feature == nil ||
		unchanged.Receipt.Feature.BeforeVersion != 3 || unchanged.Receipt.Feature.AfterVersion != 3 || !unchanged.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatal("current-account selection renewed or changed the set", unchanged.Receipt.Outcome, err)
	}
	back := stale
	back.Selection.ExpectedSetVersion = 3
	back.Selection.IdempotencyKey = key(t, "late-rollback")
	t.Run("late effect failure rolls back the active pointer", func(t *testing.T) {
		testAccountSetWriteRollback(t, ctx, pool, serviceOwner, back, second.SessionID)
	})
	back.Selection.IdempotencyKey = key(t, "lost-commit-ack")
	t.Run("acknowledgement loss cannot return session material", func(t *testing.T) {
		faultPool, fault := newSessionMutationAckFaultPool(t, ctx, pool, `INSERT INTO "session_store".session_account_set_effects(`)
		faulted, err := NewAccountSetExecutor(faultPool, config)
		if err != nil {
			t.Fatal(err)
		}
		out, err := faulted.SelectActive(ctx, back)
		var unknown identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &unknown) || out.Receipt.Outcome != identity.CommitOutcomeUnknown ||
			out.Receipt.Binding.CommandID != unknown.CommandID || out.Set != (session.SessionSet{}) || out.Session != (session.Session{}) || !out.ExpiresAt.IsZero() {
			t.Fatal("lost acknowledgement returned another outcome or authority", out.Receipt.Outcome, err)
		}
		recovered, err := restart.SelectActive(ctx, back)
		if err != nil || !recovered.Replayed || recovered.Receipt.Outcome != identity.CommitOutcomeCommitted || recovered.Receipt.Binding != out.Receipt.Binding ||
			recovered.Receipt.Feature == nil || recovered.Receipt.Feature.AfterVersion != 4 || recovered.Set != (session.SessionSet{}) || recovered.Session != (session.Session{}) {
			t.Fatal("acknowledgement loss did not recover the one original switch", recovered.Receipt.Outcome, err)
		}
		var active, version string
		if err := pool.Raw().QueryRow(ctx, `SELECT active_session_id,set_version::text FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`,
			string(get.TenantID), browser.Scope.ContainerID).Scan(&active, &version); err != nil || active != originalSpec.SessionID || version != "4" {
			t.Fatal("receipt recovery did not match the durable selected original", err)
		}
		prior, err := restart.SelectActive(ctx, choose)
		if err != nil || !prior.Replayed || prior.Receipt.Feature == nil || prior.Receipt.Feature.AfterVersion != 3 || prior.Receipt.Binding != selected.Receipt.Binding {
			t.Fatal("later switches replaced prior historical outcomes", err)
		}
	})
	current, err := restart.reader.Get(ctx, get)
	spec, specErr := current.Session.Bindings()
	if err != nil || specErr != nil || !current.Authenticated || spec.SessionID != originalSpec.SessionID || spec.FamilyID != originalSpec.FamilyID ||
		!spec.IssuedAt.Equal(originalSpec.IssuedAt) || !spec.LastActivityAt.Equal(originalSpec.LastActivityAt) || spec.Remember.AbsoluteTTL() != originalSpec.Remember.AbsoluteTTL() {
		t.Fatal("set mutations altered independent original authority or lifetime", err, specErr)
	}
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.session_account_set_effects WHERE tenant_id=$1 AND command_id IN ($2,$3,$4,$5)`,
		string(get.TenantID), string(got.Receipt.Binding.CommandID), string(added.Receipt.Binding.CommandID), string(selected.Receipt.Binding.CommandID), string(unchanged.Receipt.Binding.CommandID)).Scan(&count); err != nil || count != 4 {
		t.Fatal("not exactly one protected native effect per original command", count, err)
	}
	t.Run("surviving original selects its own slot after the active original signs out", func(t *testing.T) {
		other := choose
		other.Selection.ExpectedSetVersion = 4
		other.Selection.IdempotencyKey = key(t, "before-active-signout")
		if out, err := restart.SelectActive(ctx, other); err != nil || out.Receipt.Feature == nil || out.Receipt.Feature.AfterVersion != 5 {
			t.Fatal("could not select the independent original before signout", err)
		}

		revokeConfig := execution
		revokeConfig.Coordinator.FinalAuthentication = nil
		revoker, err := NewCookieRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: revokeConfig, Sessions: restart.reader}, []session.CSRFKey{csrfKey})
		if err != nil {
			t.Fatal(err)
		}
		admission, err := restart.reader.Get(ctx, secondGet)
		if err != nil || !admission.Authenticated {
			t.Fatal("active original did not authenticate before native signout", err)
		}
		binding := revokeBinding()
		op := session.RevokeOneOperation()
		binding.TenantID, binding.UserID, binding.ActorID = second.TenantID, second.UserID, identity.ActorID(second.UserID)
		binding.OperationID, binding.SchemaID, binding.RecordID = op.OperationID, op.SchemaID, second.SessionID
		binding.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := session.NewRevokeOneCommand(binding, admission.Session)
		if err != nil {
			t.Fatal(err)
		}
		signout, err := restart.reader.PrepareRevokeOneWithCSRF(admission, command, secondCSRF, csrfKey)
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := revoker.ExecuteRevokeOneWithCSRF(ctx, signout); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("active original did not commit native signout", err)
		}
		if out, err := restart.reader.Get(ctx, secondGet); err != nil || out.Authenticated {
			t.Fatal("signed-out original still authenticates", err)
		}

		self := SelectAccountSetRequest{Browser: browser, Current: joining, Target: joining, ExpectedCurrentSessionID: originalSpec.SessionID,
			Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: originalSpec.SessionID, ExpectedSetVersion: 5, IdempotencyKey: key(t, "surviving-original")}}
		for _, tc := range []struct {
			name   string
			change func(*SelectAccountSetRequest)
			want   error
		}{
			{"unnamed caller", func(r *SelectAccountSetRequest) { r.ExpectedCurrentSessionID = "" }, session.ErrSessionSetForbidden},
			{"missing caller synchronizer", func(r *SelectAccountSetRequest) { r.Current.CSRF = session.CSRFToken{} }, session.ErrSessionSetForbidden},
			{"missing target synchronizer", func(r *SelectAccountSetRequest) { r.Target.CSRF = session.CSRFToken{} }, session.ErrSessionSetForbidden},
			{"stale set version", func(r *SelectAccountSetRequest) { r.Selection.ExpectedSetVersion = 4 }, session.ErrSessionSetConflict},
		} {
			t.Run(tc.name, func(t *testing.T) {
				denied := self
				denied.Selection.IdempotencyKey = key(t, "survivor-denied-"+strings.ReplaceAll(tc.name, " ", "-"))
				tc.change(&denied)
				if out, err := restart.SelectActive(ctx, denied); !errors.Is(err, tc.want) || !reflect.DeepEqual(out, AccountSetResult{}) {
					t.Fatal("invalid self-selection returned authority or changed its denial", err)
				}
			})
		}
		reselected, err := restart.SelectActive(ctx, self)
		if err != nil || reselected.Replayed || reselected.Receipt.Outcome != identity.CommitOutcomeCommitted || reselected.Receipt.Feature == nil ||
			reselected.Receipt.Feature.BeforeVersion != 5 || reselected.Receipt.Feature.AfterVersion != 6 || !reselected.ExpiresAt.Equal(got.ExpiresAt) {
			t.Fatal("surviving original could not select its own retained slot", err)
		}
		projection, err := reselected.Set.Bindings()
		if err != nil || projection.ActiveSessionID != originalSpec.SessionID || projection.Version != 6 || !reflect.DeepEqual(projection.Members, members.Members) || !reflect.DeepEqual(reselected.Session, current.Session) {
			t.Fatal("self-selection replaced an original or changed retained membership", err)
		}
		survivor, err := restart.reader.Get(ctx, get)
		if err != nil || !survivor.Authenticated || !reflect.DeepEqual(survivor.Session, current.Session) {
			t.Fatal("independent signout or self-selection altered the surviving original", err)
		}
		again, err := restart.SelectActive(ctx, self)
		if err != nil || !again.Replayed || !reflect.DeepEqual(again.Receipt, reselected.Receipt) || again.Set != (session.SessionSet{}) || again.Session != (session.Session{}) || !again.ExpiresAt.IsZero() {
			t.Fatal("self-selection retry did not retain only the original receipt", err)
		}
		self.Selection.ExpectedSetVersion = 6
		self.Selection.IdempotencyKey = key(t, "surviving-original-noop")
		selfNoOp, err := restart.SelectActive(ctx, self)
		if err != nil || selfNoOp.Replayed || selfNoOp.Receipt.Outcome != identity.CommitOutcomeCommitted || selfNoOp.Receipt.Feature == nil ||
			selfNoOp.Receipt.Feature.BeforeVersion != 6 || selfNoOp.Receipt.Feature.AfterVersion != 6 || !selfNoOp.ExpiresAt.Equal(got.ExpiresAt) {
			t.Fatal("explicit current-account selection changed the set version or deadline", err)
		}
		for _, event := range []struct {
			name          string
			receipt       identity.CommandResult
			topic         string
			before, after string
		}{
			{"cross-account", selected.Receipt, "session.account-set.selected.v1", "2", "3"},
			{"ordinary no-op", unchanged.Receipt, "session.account-set.selected.v1", "3", "3"},
			{"explicit own-slot change", reselected.Receipt, "session.account-set.self-selected.v1", "5", "6"},
			{"explicit no-op", selfNoOp.Receipt, "session.account-set.selected.v1", "6", "6"},
		} {
			var topic, payloadEvent, before, after string
			if err := pool.Raw().QueryRow(ctx, `SELECT m.topic,
 convert_from(m.payload,'UTF8')::jsonb->>'event_type',
 convert_from(m.payload,'UTF8')::jsonb->>'before_version',
 convert_from(m.payload,'UTF8')::jsonb->>'after_version'
 FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
 WHERE b.tenant_id=$1 AND b.command_id=$2 AND b.event_index=0`,
				string(get.TenantID), mustCommandBytes(t, event.receipt.Binding.CommandID)).Scan(&topic, &payloadEvent, &before, &after); err != nil ||
				topic != event.topic || payloadEvent != event.topic || before != event.before || after != event.after {
				t.Fatal(event.name, "selection retained the wrong durable lifecycle event", err)
			}
		}
		var active, version string
		var effects int
		if err := pool.Raw().QueryRow(ctx, `SELECT active_session_id,set_version::text,
 (SELECT count(*) FROM session_store.session_account_set_effects WHERE tenant_id=$1 AND command_id=$3)
 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`,
			string(get.TenantID), browser.Scope.ContainerID, string(reselected.Receipt.Binding.CommandID)).Scan(&active, &version, &effects); err != nil || active != originalSpec.SessionID || version != "6" || effects != 1 {
			t.Fatal("self-selection retry changed the durable pointer or duplicated its effect", err)
		}
	})
}

func testAccountSetWriteRollback(t *testing.T, ctx context.Context, pool *database.Pool, service *AccountSetExecutor, req SelectAccountSetRequest, originalActive string) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `CREATE SEQUENCE public.m38_set_write_reached;
CREATE FUNCTION public.reject_m38_set_effect() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM session_store.session_account_sets WHERE tenant_id=NEW.tenant_id AND set_version=4) THEN
  RAISE EXCEPTION 'fixture expected the provisional set update';
 END IF;
 PERFORM nextval('public.m38_set_write_reached');
 RAISE EXCEPTION 'fixture rejects the provisional account-set effect';
END $$;
CREATE TRIGGER reject_m38_set_effect AFTER INSERT ON session_store.session_account_set_effects
 FOR EACH ROW EXECUTE FUNCTION public.reject_m38_set_effect()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(cleanup, `DROP TRIGGER reject_m38_set_effect ON session_store.session_account_set_effects;
DROP FUNCTION public.reject_m38_set_effect(); DROP SEQUENCE public.m38_set_write_reached`); err != nil {
			t.Error(err)
		}
	}()
	out, err := service.SelectActive(ctx, req)
	if err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted || out.Set != (session.SessionSet{}) || out.Session != (session.Session{}) || out.Receipt.Binding.CommandID == "" {
		t.Fatal("late failure disclosed an uncommitted account selection", err)
	}
	var reached bool
	var active, version string
	var effects int
	if err := pool.Raw().QueryRow(ctx, `SELECT is_called,(SELECT count(*) FROM session_store.session_account_set_effects WHERE tenant_id=$1 AND command_id=$3),active_session_id,set_version::text
 FROM public.m38_set_write_reached,session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`,
		string(req.Browser.Scope.TenantID), req.Browser.Scope.ContainerID, string(out.Receipt.Binding.CommandID)).Scan(&reached, &effects, &active, &version); err != nil || !reached || effects != 0 || version != "3" || active != originalActive {
		t.Fatal("late failure retained an effect or changed the original pointer", err)
	}
}
