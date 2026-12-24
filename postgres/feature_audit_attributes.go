package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// FeatureAuditAttributeKind is the closed value syntax of a feature-declared
// audit attribute. Values are opaque identifiers, never free text.
type FeatureAuditAttributeKind uint8

const (
	// FeatureAuditSafeID is 1..64 bytes of [A-Za-z0-9_-], such as a user ID.
	FeatureAuditSafeID FeatureAuditAttributeKind = iota + 1
	// FeatureAuditCommandID is a canonical identity.CommandID.
	FeatureAuditCommandID
)

// FeatureAuditAttribute declares one extra attribute on a feature
// operation's success audit. Key is a dotted pair of lower-case audit names
// outside the kernel's reserved namespaces. Field names a text FeatureField of
// the operation's original command; the kernel copies its value onto the
// success records it composes, so the attribute says nothing the journaled
// command intent did not already commit to. Field must name a non-secret
// identifier field; never a credential, code, token or contact value.
// Required makes the field mandatory: a command without it cannot succeed.
// Abort and denial audits never carry declared attributes. A declaration
// grants no authority.
type FeatureAuditAttribute struct {
	Key, Field string
	Kind       FeatureAuditAttributeKind
	Required   bool
}

// FeatureAuditAttributeContributor is a feature contributor that declares
// extra success-audit attributes per registered operation. The registry asks once,
// at composition, for each operation the contributor registers, and freezes
// the answer. Operations that declare nothing keep the fixed attribute set.
type FeatureAuditAttributeContributor interface {
	FeatureContributor
	FeatureAuditAttributes(identity.FeatureOperation) []FeatureAuditAttribute
}

const maxFeatureAuditAttributes = 8

// reservedAuditNamespaces are owned by the kernel's fixed attribute set.
var reservedAuditNamespaces = []string{"identity", "command", "retention", "aggregate", "privacy", "authorization", "error", "admin", "authentication"}

func validFeatureAuditAttributes(attrs []FeatureAuditAttribute) bool {
	if len(attrs) > maxFeatureAuditAttributes {
		return false
	}
	keys := make(map[string]struct{}, len(attrs))
	fields := make(map[string]struct{}, len(attrs))
	for _, a := range attrs {
		namespace, name, dotted := strings.Cut(a.Key, ".")
		if !dotted || !auditName(namespace) || !auditName(name) || len(a.Key) > 96 || a.Field == "" || len(a.Field) > 128 || a.Kind != FeatureAuditSafeID && a.Kind != FeatureAuditCommandID {
			return false
		}
		for _, reserved := range reservedAuditNamespaces {
			if namespace == reserved {
				return false
			}
		}
		if _, duplicate := keys[a.Key]; duplicate {
			return false
		}
		if _, duplicate := fields[a.Field]; duplicate {
			return false
		}
		keys[a.Key], fields[a.Field] = struct{}{}, struct{}{}
	}
	return true
}

// declaredFeatureAuditValues copies the feature's declared audit attributes
// from its original command for the records the kernel composes on success.
// A declared field present in the command must hold a value of its kind; a
// Required attribute's field must be present. Nil means nothing is declared.
func declaredFeatureAuditValues(registry *contributorRegistryState, feature *FeatureRegistration, command identity.Command) (map[string]string, error) {
	if registry == nil || feature == nil {
		return nil, nil
	}
	declared := registry.featureAuditAttributes[featureKey(feature.Operation)]
	if len(declared) == 0 {
		return nil, nil
	}
	// The command may carry credential custody, so read it through the
	// codec's projection, which admits every feature variant the kernel runs.
	spec, ok := commandFeature(command)
	if !ok || spec.Operation != feature.Operation {
		return nil, invalidAudit()
	}
	values := make(map[string]string, len(declared))
	for _, a := range declared {
		value, found := featureTextField(spec.Fields, a.Field)
		if !found {
			if a.Required {
				return nil, invalidAudit()
			}
			continue
		}
		if !validFeatureAuditValue(a.Kind, value) {
			return nil, invalidAudit()
		}
		values[a.Key] = value
	}
	return values, nil
}

// declaredFeatureAuditKey reports whether key is a declared audit attribute
// the kernel put on the records being staged, for the fixed attribute switch.
// Outside success staging no declared key is admitted.
func declaredFeatureAuditKey(w Work, key string) bool {
	if w.state == nil {
		return false
	}
	_, present := w.state.featureAuditValues[key]
	return present
}

// validFeatureAuditAttributeValues requires a staged record to carry each
// declared attribute the kernel composed, with exactly its copied value.
// Records staged outside success carry none.
func validFeatureAuditAttributeValues(w Work, attrs map[string]string) bool {
	if w.state == nil {
		return false
	}
	for key, value := range w.state.featureAuditValues {
		if attrs[key] != value {
			return false
		}
	}
	return true
}

func featureTextField(fields []identity.FeatureField, name string) (string, bool) {
	for _, f := range fields {
		if f.Name == name {
			if f.Value.Kind != identity.FeatureText {
				return "", false
			}
			return f.Value.Text, true
		}
	}
	return "", false
}

func validFeatureAuditValue(kind FeatureAuditAttributeKind, value string) bool {
	switch kind {
	case FeatureAuditSafeID:
		return auditSafeID(value)
	case FeatureAuditCommandID:
		id, err := identity.ParseCommandID(value)
		return err == nil && string(id) == value
	}
	return false
}
