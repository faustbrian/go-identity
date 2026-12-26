package postgres

import identity "github.com/faustbrian/go-identity"

// AuditFreeTextReference replaces a free-text attribute value in an audit
// record. The text itself travels beside the record in StagedAudit.FreeText,
// so the record's canonical bytes and digest never contain it and the audit
// store can erase it later without breaking integrity.
const AuditFreeTextReference = "free-text:v1"

// AuditFreeText is one free-text attribute removed from a staged record. Key
// is the attribute key the record holds AuditFreeTextReference for, SubjectID
// the user the text is about, and Text the original command's value.
type AuditFreeText struct {
	Key       string
	SubjectID identity.UserID
	Text      string
}

// AuditFreeTextContributor is an audit contributor that stores every
// StagedAudit.FreeText entry in the same transaction as its record and can
// erase it. A composition whose commands stage free text must register one;
// staging such a record without it fails closed.
type AuditFreeTextContributor interface {
	AuditContributor
	// PersistsAuditFreeText declares the capability; it performs no I/O.
	PersistsAuditFreeText()
}

// auditFreeTextKeys are the only attributes whose value moves to the side
// store. Every other attribute value stays a closed identifier.
var auditFreeTextKeys = []string{"admin.reason"}

func workHasAuditFreeTextContributor(w Work) bool {
	if w.state == nil || w.state.registry == nil {
		return false
	}
	for _, entry := range w.state.registry.entries {
		if _, ok := entry.contributor.(AuditFreeTextContributor); ok {
			return true
		}
	}
	return false
}
