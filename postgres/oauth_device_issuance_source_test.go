package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func deviceIssuanceSourceWork(t *testing.T, stage string) (Work, *oauthConsentProbe, CredentialAdmission, UserAuthorizationAdmission) {
	t.Helper()
	w, owner, credential, policy := deviceSourceWork(t, stage)
	var original *identity.Command
	switch stage {
	case "prepare":
		original = w.state.featurePreparationCommand
	case "apply":
		original = w.state.featureApplyCommand
	case "final":
		original = w.state.featureCommitCommand
	default:
		t.Fatal("unsupported issuance fixture stage")
	}
	spec, ok := original.Feature()
	if !ok {
		t.Fatal("original device source fixture is not a feature command")
	}
	spec.Operation = identity.FeatureOperation{Owner: "oauth-server/device", OperationID: "identity.oauth-server.device-authorize", SchemaID: "identity.oauth-server.device-authorize.native-device-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	command := featureCodecCommand(t, spec)
	w.state.binding = spec.Binding
	w.state.feature.Operation = spec.Operation
	owner.operations = []identity.FeatureOperation{spec.Operation}
	switch stage {
	case "prepare":
		w.state.featurePreparationCommand = &command
		w.state.featurePreparationPlan.binding = spec.Binding
	case "apply":
		w.state.featureApplyCommand = &command
	case "final":
		w.state.featureCommitCommand = &command
	}
	return w, owner, credential, policy
}

func TestOAuthDeviceIssuanceSourceCandidatePreservesOriginalClientScope(t *testing.T) {
	for _, stage := range []string{"prepare", "apply", "final"} {
		t.Run(stage, func(t *testing.T) {
			w, owner, credential, policy := deviceIssuanceSourceWork(t, stage)
			frozen := w.state.binding
			binding, err := w.oauthDeviceIssuanceSourceBinding(owner, credential, policy)
			want := frozen
			want.UserID = credential.Credential.UserID
			if err != nil || binding != want || w.state.binding != frozen {
				t.Fatal("issuance lookup lost original human source or relabeled actual client", err)
			}
			if binding.ActorKind != authorization.SubjectServiceAccount || binding.ActorID != "screen-client" || binding.AnonymousFlowID != binding.RecordID {
				t.Fatal("source lookup changed the native client actor or anonymous flow")
			}
			if w.state.sqlStarted || w.state.authenticationChecked || w.state.oauthConsent != nil || w.state.issuance != nil || w.state.failed != nil {
				t.Fatal("pure source candidate performed work or created authentication, consent or issuance authority")
			}
		})
	}
}

func TestOAuthDeviceIssuanceAndTokenSourceCandidatesRemainDistinct(t *testing.T) {
	for _, stage := range []string{"prepare", "apply", "final"} {
		t.Run(stage, func(t *testing.T) {
			issuance, owner, credential, policy := deviceIssuanceSourceWork(t, stage)
			if binding, err := issuance.oauthDeviceGrantSourceBinding(owner, credential, policy); err == nil || binding != (identity.CommandBinding{}) {
				t.Fatal("token-source fence accepted original issuance purpose")
			}
			token, tokenOwner, tokenCredential, tokenPolicy := deviceSourceWork(t, stage)
			frozen := token.state.binding
			binding, err := token.oauthDeviceGrantSourceBinding(tokenOwner, tokenCredential, tokenPolicy)
			want := frozen
			want.UserID = tokenCredential.Credential.UserID
			if err != nil || binding != want || token.state.binding != frozen {
				t.Fatal("closed token-source candidate changed", err)
			}
			if binding, err := token.oauthDeviceIssuanceSourceBinding(tokenOwner, tokenCredential, tokenPolicy); err == nil || binding != (identity.CommandBinding{}) {
				t.Fatal("issuance-source fence accepted a device-token purpose")
			}
		})
	}
}

func TestOAuthDeviceIssuanceSourceRejectsForeignScopeBeforeSQL(t *testing.T) {
	for _, mode := range []string{
		"foreign source", "foreign policy subject", "foreign credential tenant", "foreign policy tenant",
		"zero user epoch", "zero identifier epoch", "zero credential epoch", "zero policy epoch",
		"foreign credential owner", "foreign credential kind", "foreign participant", "returned invocation",
		"missing original command", "wrong descriptor", "wrong schema", "human actor", "effective user", "wrong flow",
		"wrong client field", "wrong grant field", "wrong source field", "missing source field", "wrong field kind",
		"different original client", "different original command", "ordinary operation", "nil context", "cancelled context",
	} {
		t.Run(mode, func(t *testing.T) {
			w, owner, credential, policy := deviceIssuanceSourceWork(t, "apply")
			selected := FeatureExecutionContributor(owner)
			ctx := context.Context(t.Context())
			switch mode {
			case "foreign source":
				credential.Credential.UserID = "other"
			case "foreign policy subject":
				policy.Scope.SubjectID = "other"
			case "foreign credential tenant":
				credential.Credential.TenantID = "other"
			case "foreign policy tenant":
				policy.Scope.TenantID = "other"
			case "zero user epoch":
				credential.UserAuthorityVersion = 0
			case "zero identifier epoch":
				credential.IdentifierAuthorityVersion = 0
			case "zero credential epoch":
				credential.CredentialAuthorityVersion = 0
			case "zero policy epoch":
				policy.Version = 0
			case "foreign credential owner":
				credential.Credential.Owner = "other"
			case "foreign credential kind":
				credential.Credential.Kind = identity.CredentialPasskey
			case "foreign participant":
				selected = &oauthConsentProbe{}
			case "returned invocation":
				w.state.featureInvocation = nil
			case "missing original command":
				w.state.featureApplyCommand = nil
			case "wrong descriptor":
				w.state.feature.Contributor.Version++
			case "wrong schema":
				w.state.feature.Operation.SchemaID += ".other"
			case "human actor":
				w.state.binding.ActorKind = authorization.SubjectUser
			case "effective user":
				w.state.binding.UserID = credential.Credential.UserID
			case "wrong flow":
				w.state.binding.AnonymousFlowID = "other"
			case "wrong client field", "wrong grant field", "wrong source field", "missing source field", "wrong field kind", "different original client", "different original command", "ordinary operation":
				spec, _ := w.state.featureApplyCommand.Feature()
				switch mode {
				case "different original client":
					spec.Binding.ActorID = "other-client"
				case "different original command":
					spec.Binding.CorrelationID = "other-command"
				case "ordinary operation":
					spec.Operation.OperationID = "identity.oauth-server.device-inspect"
					spec.Operation.SchemaID = "identity.oauth-server.device-inspect.native-device-v1"
					spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
					w.state.binding = spec.Binding
					w.state.feature.Operation = spec.Operation
				case "missing source field":
					for n, field := range spec.Fields {
						if field.Name == "oauth.device-source-user" {
							spec.Fields = append(spec.Fields[:n:n], spec.Fields[n+1:]...)
							break
						}
					}
				default:
					fieldName := map[string]string{"wrong client field": "oauth.client", "wrong grant field": "oauth.grant", "wrong source field": "oauth.device-source-user", "wrong field kind": "oauth.device-source-user"}[mode]
					for n := range spec.Fields {
						if spec.Fields[n].Name == fieldName {
							spec.Fields[n].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "other"}
							if mode == "wrong field kind" {
								spec.Fields[n].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
							}
						}
					}
				}
				command := featureCodecCommand(t, spec)
				w.state.featureApplyCommand = &command
			case "nil context":
				ctx = nil
			case "cancelled context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			frozen := w.state.binding
			reader, ok := any(w).(interface {
				RequireOAuthDeviceIssuanceSource(context.Context, FeatureExecutionContributor, CredentialAdmission, UserAuthorizationAdmission) (time.Time, error)
			})
			if !ok {
				t.Fatal("closed original issuance source fence is missing")
			}
			at, err := reader.RequireOAuthDeviceIssuanceSource(ctx, selected, credential, policy)
			if err == nil || !at.IsZero() || w.state.failed == nil || w.state.sqlStarted || w.state.binding != frozen || w.usable() == nil {
				t.Fatal("foreign issuance source reached SQL, changed client custody or left usable Work", err)
			}
			if mode == "cancelled context" && !errors.Is(err, context.Canceled) {
				t.Fatal("issuance source fence lost original cancellation", err)
			}
		})
	}
}

func TestOAuthDeviceIssuanceSourceRejectsPreparationWithoutOriginalPlan(t *testing.T) {
	w, owner, credential, policy := deviceIssuanceSourceWork(t, "prepare")
	w.state.featurePreparationPlan = nil
	if binding, err := w.oauthDeviceIssuanceSourceBinding(owner, credential, policy); err == nil || binding != (identity.CommandBinding{}) || w.state.sqlStarted {
		t.Fatal("preparation without its original plan acquired a source candidate")
	}
}
