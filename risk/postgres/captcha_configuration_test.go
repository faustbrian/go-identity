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
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func configurationFixture(t *testing.T) (*CaptchaSiteConfigurationChange, risk.EvidenceKey, risk.CaptchaEvidenceIssuerConfig, risk.CaptchaEvidenceIssuerConfig) {
	t.Helper()
	cfg := siteAuthorityConfig()
	cfg.PolicyVersion = 3
	site, err := NewCaptchaSiteAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, key, old := captchaConfiguredFixture(t, captchaFlowFixture(), time.Now().UTC())
	next := old
	next.Hostnames = []string{"next.example.com"}
	currentCustody, err := risk.NewCaptchaEvidenceCustody(old)
	if err != nil {
		t.Fatal(err)
	}
	nextCustody, err := risk.NewCaptchaEvidenceCustody(next)
	if err != nil {
		t.Fatal(err)
	}
	change, err := NewCaptchaSiteConfigurationChange(CaptchaSiteConfigurationChangeConfig{Authority: site, Current: currentCustody, Next: nextCustody, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	return change, key, old, next
}

func TestCaptchaConfigurationChangeRequiresGenuineCustodyAndSameWork(t *testing.T) {
	c, key, old, _ := configurationFixture(t)
	current, _ := risk.NewCaptchaEvidenceCustody(old)
	if _, err := NewCaptchaSiteConfigurationChange(CaptchaSiteConfigurationChangeConfig{Authority: c.site, Current: current, Next: current, EvidenceKeys: []risk.EvidenceKey{key}}); err == nil {
		t.Fatal("same verifier relabeled as changed")
	}
	op := identity.CaptchaSiteConfigurationChangeOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: c.site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(c.site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: c.site.config.PolicyID, PolicyVersion: 3}
	command, err := c.PrepareChange(b, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyFeature(context.Background(), kernel.Work{}, command); err == nil {
		t.Fatal("configuration changed outside original Work")
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	if _, err := c.PrepareChange(foreign, 1); err == nil {
		t.Fatal("foreign tenant changed site")
	}
	stale := b
	stale.PolicyVersion++
	if _, err := c.PrepareChange(stale, 1); err == nil {
		t.Fatal("foreign policy selected configuration change")
	}
	foreignConfig := old
	foreignConfig.Hostnames = []string{"foreign.example.com"}
	foreignCustody, err := risk.NewCaptchaEvidenceCustody(foreignConfig)
	if err != nil {
		t.Fatal(err)
	}
	repositoryConfig := Config{Schema: c.site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{foreignCustody}, CaptchaSiteConfiguration: c}
	if _, err := NewRepository(repositoryConfig); err == nil {
		t.Fatal("unreviewed foreign verifier selected under same site/version labels")
	}
	for _, value := range []any{c, CaptchaSiteConfigurationChangeConfig{Authority: c.site, Current: current}, CaptchaSiteConfigurationChangeExecutorConfig{Change: c}, CaptchaSiteConfigurationChangeExecutor{}, CaptchaSiteVerifierProvisioningSource{Change: c, Version: 61}} {
		if strings.Contains(fmt.Sprintf("%#v", value), c.site.config.Site) {
			t.Fatal("site configuration leaked through logging")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("site configuration serialized")
		}
	}
}

func TestCaptchaConfigurationMigrationAndGenesisAreExplicit(t *testing.T) {
	c, _, _, _ := configurationFixture(t)
	for _, source := range []migrations.Source{CaptchaSiteConfigurationMigrationSource{Schema: c.site.config.Schema, Version: 60}, CaptchaSiteVerifierProvisioningSource{Change: c, Version: 61}} {
		ms, err := source.Load(context.Background())
		if err != nil || len(ms) != 1 || ms[0].DownSQL() != "" {
			t.Fatal("explicit forward migration", err)
		}
	}
}
