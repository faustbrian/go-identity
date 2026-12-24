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

// FeatureAuditAttribute declares one extra attribute a feature operation's
// own audit records may carry. Key is a dotted pair of lower-case audit names
// outside the kernel's reserved namespaces. Field names a text FeatureField
// of the operation's original command: the attribute's value must equal that
// field exactly, so it says nothing the journaled command intent did not
// already commit to. Field must name a non-secret identifier field; never a
// credential, code, token or contact value. Required makes it mandatory on
// the records the contributor stages whenever the command carries the field;
// kernel-composed abort and denial audits may omit it. A declaration grants
// no authority.
type FeatureAuditAttribute struct {
	Key, Field string
	Kind       FeatureAuditAttributeKind
	Required   bool
}

// FeatureAuditAttributeContributor is a feature contributor that declares
// extra audit attributes per registered operation. The registry asks once,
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

// featureAuditAttributes returns the frozen declaration of the Work's feature.
func (w Work) featureAuditAttributes() []FeatureAuditAttribute {
	if w.state == nil || w.state.feature == nil || w.state.registry == nil {
		return nil
	}
	return w.state.registry.featureAuditAttributes[featureKey(w.state.feature.Operation)]
}

// validFeatureAuditAttributeValues checks a contributor-staged record's
// declared attributes against the Work's original feature command: each
// present attribute equals its field, an attribute whose field is absent is
// absent, and a Required attribute is present whenever its field is.
func validFeatureAuditAttributeValues(w Work, attrs map[string]string) bool {
	declared := w.featureAuditAttributes()
	if len(declared) == 0 {
		return true
	}
	if w.state.featureApplyCommand == nil {
		return false
	}
	spec, ok := w.state.featureApplyCommand.Feature()
	if !ok || spec.Binding != w.state.binding {
		return false
	}
	for _, a := range declared {
		value, present := attrs[a.Key]
		field, found := featureTextField(spec.Fields, a.Field)
		switch {
		case !found && present:
			return false
		case !found:
			continue
		case !present:
			if a.Required {
				return false
			}
			continue
		}
		if value != field || !validFeatureAuditValue(a.Kind, value) {
			return false
		}
	}
	return true
}

// declaredFeatureAuditKey reports whether key is declared for the Work's
// feature, for the fixed attribute switch.
func declaredFeatureAuditKey(w Work, key string) bool {
	for _, a := range w.featureAuditAttributes() {
		if a.Key == key {
			return true
		}
	}
	return false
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
