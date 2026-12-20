package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func siteAuthorityConfig() CaptchaSiteAuthorityConfig {
	return CaptchaSiteAuthorityConfig{Schema: "risk_store", SiteID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "AgICAgICAgICAgICAgICAg", Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", PolicyID: "captcha-policy", PolicyVersion: 9, AuthorityNamespace: "captcha-site-admin", MaximumDuration: time.Second}
}

func TestCaptchaSiteAuthorityDiagnosticsDoNotExposeConfiguredSite(t *testing.T) {
	cfg := siteAuthorityConfig()
	a, err := NewCaptchaSiteAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{cfg, a, CaptchaSiteDisableExecutorConfig{Authority: a}, &CaptchaSiteDisableExecutor{site: a}} {
		if strings.Contains(fmt.Sprintf("%#v", v), cfg.Site) || strings.Contains(fmt.Sprintf("%+v", v), string(cfg.SiteID)) {
			t.Fatal("automatic diagnostics exposed configured site")
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("automatic serialization accepted site custody")
		}
	}
}

func TestCaptchaSiteAuthorityPreparesDistinctOriginalIDsAndRequiresSameWork(t *testing.T) {
	a, err := NewCaptchaSiteAuthority(siteAuthorityConfig())
	if err != nil {
		t.Fatal(err)
	}
	op := identity.CaptchaSiteDisableOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: siteAuthorityConfig().TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(siteAuthorityConfig().SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "captcha-policy", PolicyVersion: 9, CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	c, err := a.PrepareDisable(b, 1)
	if err != nil {
		t.Fatal(err)
	}
	other := b
	other.CommandID = "BQUFBQUFBQUFBQUFBQUFBQ"
	other.CorrelationID = string(other.CommandID)
	d, err := a.PrepareDisable(other, 1)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.Feature()
	ds, _ := d.Feature()
	event := func(s identity.FeatureCommandSpec) string {
		for _, f := range s.Fields {
			if f.Name == "site.event-id" {
				return f.Value.Text
			}
		}
		return ""
	}
	if s.Operation != op || event(s) == "" || event(s) == event(ds) {
		t.Fatal("original per-event identity missing or reused")
	}
	if _, err := a.ApplyFeature(context.Background(), kernel.Work{}, c); err == nil {
		t.Fatal("site disabled without original Work")
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.TenantID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(b *identity.CommandBinding) { b.RecordID = "BgYGBgYGBgYGBgYGBgYGBg" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectUser },
	} {
		bad := b
		mutate(&bad)
		if _, err := a.PrepareDisable(bad, 1); err == nil {
			t.Fatal("foreign site preparation accepted")
		}
	}
}
