package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func hibpCacheAuthorityConfig() HIBPCacheResetAuthorityConfig {
	return HIBPCacheResetAuthorityConfig{Schema: "risk_store", ProfileID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", ConfigurationVersion: "configured-v1", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: 3, AuthorityNamespace: "hibp-cache-control-v1", MaximumDuration: time.Second}
}

func TestHIBPCacheResetRuntimeDoesNotSerializeTrustedConfiguration(t *testing.T) {
	cfg := hibpCacheAuthorityConfig()
	a, err := NewHIBPCacheResetAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{cfg, a, HIBPCacheResetExecutorConfig{Authority: a, Coordinator: kernel.CoordinatorConfig{RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}}, HIBPCacheResetExecutor{}, HIBPCacheResetSelection{}} {
		if text := fmt.Sprintf("%#v", value); !strings.Contains(strings.ToLower(text), "redacted") || strings.Contains(text, cfg.ConfigurationVersion) {
			t.Fatal("trusted configuration leaked through formatting")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("trusted runtime serialized")
		}
	}
}

func hibpCacheBinding() identity.CommandBinding {
	c := hibpCacheAuthorityConfig()
	op := identity.HIBPCacheResetOperation()
	return identity.CommandBinding{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: c.TenantID, ActorID: "BQUFBQUFBQUFBQUFBQUFBQ", ActorKind: authorization.SubjectServiceAccount, RecordID: string(c.ProfileID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, CorrelationID: "BAQEBAQEBAQEBAQEBAQEBA"}
}

func TestHIBPCacheResetNativeShapeAndOriginalIntent(t *testing.T) {
	a, err := NewHIBPCacheResetAuthority(hibpCacheAuthorityConfig())
	if err != nil {
		t.Fatal(err)
	}
	b := hibpCacheBinding()
	command, err := a.PrepareReset(b, 7, 9, hibpTestDirectory(b.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	s, event, epoch, before, err := a.decode(command)
	if err != nil || s.Binding != b || epoch != 9 || before != 7 || event == "" || string(event) == string(b.CommandID) {
		t.Fatal("prepared reset lost original scope/version/event", err)
	}
	reg := kernel.HIBPCacheResetRegistration()
	p := kernel.CommandPlan{Feature: &reg, SubjectType: "hibp_configuration", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleHIBPCacheResetV1), BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	if err := a.ValidateFeatureCommand(command, p); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser },
		func(s *identity.FeatureCommandSpec) {
			s.Fields = append(s.Fields, textField("hibp.foreign", "unsupported"))
		},
		func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:len(s.Fields)-1] },
		func(s *identity.FeatureCommandSpec) {
			s.Fields[len(s.Fields)-1] = uintField(hibpDirectoryTenantField, 0)
		},
		func(s *identity.FeatureCommandSpec) {
			s.Fields[len(s.Fields)-3] = textField(hibpDirectoryAuthorityField, "")
		},
	} {
		altered := s
		altered.Fields = append([]identity.FeatureField(nil), s.Fields...)
		edit(&altered)
		changed, err := identity.NewFeatureCommand(altered)
		if err != nil {
			continue
		}
		if _, _, _, _, err := a.decode(changed); err == nil {
			t.Fatal("foreign native reset intent admitted")
		}
	}
	for _, directory := range []kernel.DirectoryAuthorityAdmission{{}, hibpTestDirectory("BgYGBgYGBgYGBgYGBgYGBg"), {Query: hibpTestDirectory(b.TenantID).Query, GlobalVersion: 1}} {
		if _, err := a.PrepareReset(b, 7, 9, directory); err == nil {
			t.Fatal("reset prepared without exact enabled directory authority")
		}
	}
	for _, expected := range []uint64{0, ^uint64(0)} {
		if _, err := a.PrepareReset(b, expected, 9, hibpTestDirectory(b.TenantID)); err == nil {
			t.Fatal("invalid predecessor admitted")
		}
	}
	if _, err := a.PrepareReset(b, 7, 0, hibpTestDirectory(b.TenantID)); err == nil {
		t.Fatal("missing current actor epoch admitted")
	}
	p.Lifecycle.AfterVersion = 9
	if err := a.ValidateFeatureCommand(command, p); err == nil {
		t.Fatal("false native successor admitted")
	}
}

func TestHIBPCacheResetNativeConfigRejectsIncompleteScope(t *testing.T) {
	for _, edit := range []func(*HIBPCacheResetAuthorityConfig){
		func(c *HIBPCacheResetAuthorityConfig) { c.Schema = "bad;schema" },
		func(c *HIBPCacheResetAuthorityConfig) { c.ProfileID = "" },
		func(c *HIBPCacheResetAuthorityConfig) { c.TenantID = "" },
		func(c *HIBPCacheResetAuthorityConfig) { c.ConfigurationVersion = "" },
		func(c *HIBPCacheResetAuthorityConfig) { c.PolicyVersion = 0 },
		func(c *HIBPCacheResetAuthorityConfig) { c.MaximumDuration = 0 },
	} {
		c := hibpCacheAuthorityConfig()
		edit(&c)
		if _, err := NewHIBPCacheResetAuthority(c); err == nil {
			t.Fatal("incomplete native cache authority admitted")
		}
	}
}

func hibpTestDirectory(tenant identity.TenantID) kernel.DirectoryAuthorityAdmission {
	return kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: "hibp-deployment", TenantID: tenant}, GlobalVersion: 1, TenantVersion: 1}
}
