package mfapostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func recoveryIssueDeliveryCommand(t *testing.T, b identity.CommandBinding, intent mfa.AdminMFARecoveryIssueIntent) (identity.Command, kernel.FeatureRegistration) {
	t.Helper()
	field, err := AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		t.Fatal(err)
	}
	op := adminMFARecoveryIssueActorOperation()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	return command, kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
}

func TestAdminMFARecoveryIssueDeliveryRestoresOriginalPairedNativeCustody(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		t.Run(string(kind), func(t *testing.T) {
			b, intent, original, recipient, c := recoveryIssueDeliveryFixture(t, kind)
			field, err := AdminMFARecoveryIssueActorIntentField(intent)
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: adminMFARecoveryIssueActorOperation(), Fields: []identity.FeatureField{field}})
			if err != nil {
				t.Fatal(err)
			}
			config := recoveryIssueDeliveryBridgeConfig(c)
			prepared, err := PrepareAdminMFARecoveryIssueDelivery(context.Background(), command, intent, original, recipient, 7, config)
			if err != nil {
				t.Fatal(err)
			}
			issuance, delivery, err := prepared.Plans()
			if err != nil {
				t.Fatal(err)
			}
			plan := kernel.CommandPlan{CapabilityIssuance: &issuance, Delivery: &delivery}
			iwire, dwire, err := prepared.Checkpoints()
			if err != nil {
				t.Fatal(err)
			}
			// Restore must not depend on rendering, endpoint selection or a sender.
			config.Renderer = nil
			config.Endpoint = ""
			restored, err := RestoreAdminMFARecoveryIssueDelivery(context.Background(), command, intent, original, 7, plan, iwire, dwire, config)
			if err != nil {
				t.Fatal(err)
			}
			ri, rd, err := restored.Plans()
			if err != nil || !reflect.DeepEqual(ri, issuance) || !reflect.DeepEqual(rd, delivery) {
				t.Fatal("restore changed original paired plans", err)
			}
			ri.Grants[0].CapabilityID = "changed"
			rd.Intents[0].Purpose = "changed"
			ri, rd, _ = restored.Plans()
			if !reflect.DeepEqual(ri, issuance) || !reflect.DeepEqual(rd, delivery) {
				t.Fatal("plan copies changed retained custody")
			}
			iwire[0] ^= 1
			dwire[0] ^= 1
			ci, cd, err := prepared.Checkpoints()
			if err != nil || bytes.Equal(ci, iwire) || bytes.Equal(cd, dwire) {
				t.Fatal("checkpoint copies aliased retained custody")
			}
			if _, err := json.Marshal(restored); err == nil {
				t.Fatal("custody serialized")
			}
			if strings.Contains(fmt.Sprintf("%#v", restored), recipient.Identifier.CanonicalValue) {
				t.Fatal("custody logged recipient")
			}
			if err := StageAdminMFARecoveryIssueDelivery(context.Background(), kernel.Work{}, nil, command, plan, restored); err == nil {
				t.Fatal("restore fabricated execution authority")
			}
		})
	}
}

func TestAdminMFARecoveryIssueDeliveryRestoreRejectsSubstitutionWithoutUsablePrefix(t *testing.T) {
	b, intent, original, recipient, c := recoveryIssueDeliveryFixture(t, identity.IdentifierEmail)
	command, _ := recoveryIssueDeliveryCommand(t, b, intent)
	config := recoveryIssueDeliveryBridgeConfig(c)
	prepared, err := PrepareAdminMFARecoveryIssueDelivery(context.Background(), command, intent, original, recipient, 7, config)
	if err != nil {
		t.Fatal(err)
	}
	issuance, delivered, err := prepared.Plans()
	if err != nil {
		t.Fatal(err)
	}
	iwire, dwire, err := prepared.Checkpoints()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"generation", "issuance", "delivery", "missing-issuance", "missing-delivery", "plan-grant", "plan-delivery", "scope", "intent", "foreign-command", "zero-profile", "cancelled", "nil-context"} {
		t.Run(name, func(t *testing.T) {
			planIssue, planDelivery := issuance, delivered
			planIssue.Grants = append(planIssue.Grants[:0:0], issuance.Grants...)
			planDelivery.Intents = append(planDelivery.Intents[:0:0], delivered.Intents...)
			plan := kernel.CommandPlan{CapabilityIssuance: &planIssue, Delivery: &planDelivery}
			iw, dw, scope, selected, generation := bytes.Clone(iwire), bytes.Clone(dwire), original, intent, uint64(7)
			candidate, config := command, config
			ctx := context.Background()
			switch name {
			case "generation":
				generation++
			case "issuance":
				iw[len(iw)-1] ^= 1
			case "delivery":
				dw[len(dw)-1] ^= 1
			case "missing-issuance":
				plan.CapabilityIssuance = nil
			case "missing-delivery":
				plan.Delivery = nil
			case "plan-grant":
				planIssue.Grants[0].CapabilityID = "AAAAAAAAAAAAAAAAAAAABw"
			case "plan-delivery":
				planDelivery.Intents[0].TemplateVersion++
			case "scope":
				scope.CredentialAuthorityVersion++
			case "intent":
				s := selected.Spec()
				s.Reason = "changed approved reason"
				selected, err = mfa.NewAdminMFARecoveryIssueIntent(s)
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-command":
				foreign := b
				foreign.CommandID = "AAAAAAAAAAAAAAAAAAAABw"
				candidate, _ = recoveryIssueDeliveryCommand(t, foreign, intent)
			case "zero-profile":
				config.Profile = mfa.AdminMFARecoveryCapabilityProfile{}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-context":
				ctx = nil
			}
			out, err := RestoreAdminMFARecoveryIssueDelivery(ctx, candidate, selected, scope, generation, plan, iw, dw, config)
			if err == nil {
				t.Fatal("substituted restore accepted")
			}
			if _, _, err := out.Plans(); err == nil {
				t.Fatal("restore failure retained usable prefix")
			}
			if _, _, err := out.Checkpoints(); err == nil {
				t.Fatal("restore failure retained checkpoint")
			}
		})
	}
}

func recoveryIssueDeliveryBridgeConfig(c adminMFARecoveryIssueDeliveryPreparation) AdminMFARecoveryIssueDeliveryConfig {
	return AdminMFARecoveryIssueDeliveryConfig{Issuer: c.issuer, Codec: c.codec, Profile: c.profile, Delivery: c.owner, Renderer: c.renderer, Resolver: c.resolver, Endpoint: c.endpoint, AllowedEndpoints: c.allowedEndpoints, Template: c.template, TemplateVersion: c.templateVersion, ProviderVersion: c.providerVersion, Locales: c.locales, ScopeKey: c.scopeKey, Timeout: c.timeout}
}
