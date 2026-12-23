package platformhttp

import (
	"crypto/sha256"
	"strconv"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// Request is one decoded platform catalog request. Only this package's six
// request types implement it.
type Request interface {
	operation() string
	canonical(write func(string))
}

// StatementCreate creates one permission statement. Statement.PermissionID is
// empty: the owner assigns the stable statement ID.
type StatementCreate struct {
	Actor          authorization.Subject
	IdempotencyKey authorization.IdempotencyKey
	Statement      authorization.PermissionStatement
}

// StatementUpdate replaces one statement's complete body at ExpectedVersion.
type StatementUpdate struct {
	Actor           authorization.Subject
	IdempotencyKey  authorization.IdempotencyKey
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	Replacement     authorization.PermissionStatement
}

// StatementDelete takes the next step of deleting one statement. It carries
// no request key: repeat the same request until the phase is deleted.
type StatementDelete struct {
	Actor           authorization.Subject
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	DetachFromRoles bool
}

// RoleCreate creates one role with the caller's stable role ID.
type RoleCreate struct {
	Actor          authorization.Subject
	IdempotencyKey authorization.IdempotencyKey
	RoleID         authorization.RoleID
	Name           string
	StatementIDs   []authorization.StatementID
}

// RoleUpdate replaces one role's name and complete statement set.
type RoleUpdate struct {
	Actor           authorization.Subject
	IdempotencyKey  authorization.IdempotencyKey
	RoleID          authorization.RoleID
	ExpectedVersion uint64
	Name            string
	StatementIDs    []authorization.StatementID
}

// RoleDelete takes the next step of deleting one role; Replacement, when set,
// is the role the drain gives each holder instead.
type RoleDelete struct {
	Actor           authorization.Subject
	RoleID          authorization.RoleID
	ExpectedVersion uint64
	Replacement     authorization.RoleID
}

func (StatementCreate) operation() string { return statementCreateOperation }
func (StatementUpdate) operation() string { return statementUpdateOperation }
func (StatementDelete) operation() string { return statementDeleteOperation }
func (RoleCreate) operation() string      { return roleCreateOperation }
func (RoleUpdate) operation() string      { return roleUpdateOperation }
func (RoleDelete) operation() string      { return roleDeleteOperation }

func writeSubject(write func(string), s authorization.Subject) {
	write(string(s.Kind))
	write(string(s.ID))
}

func writeKey(write func(string), key authorization.IdempotencyKey) bool {
	digest, err := key.Digest(intentAuthority[:])
	if err != nil {
		return false
	}
	write(string(digest[:]))
	return true
}

func writeStatement(write func(string), s authorization.PermissionStatement) {
	write(string(s.PermissionID))
	write(string(s.ResourceType))
	write(string(s.ResourceID))
	write(string(s.Action))
	write(strconv.Itoa(len(s.Conditions)))
	for _, c := range s.Conditions {
		write(string(c.Attribute))
		write(strconv.Itoa(int(c.Operator)))
		wire, _ := encodeValue(c.Value)
		write(wire.Kind)
		write(wire.String)
		write(strconv.FormatBool(wire.Bool))
		write(wire.Number)
		var set []string
		if wire.Set != nil {
			set = *wire.Set
		}
		write(strconv.Itoa(len(set)))
		for _, member := range set {
			write(member)
		}
	}
}

func writeIDs(write func(string), ids []authorization.StatementID) {
	write(strconv.Itoa(len(ids)))
	for _, id := range ids {
		write(string(id))
	}
}

func (r StatementCreate) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	writeStatement(write, r.Statement)
	if !writeKey(write, r.IdempotencyKey) {
		write("\xff")
	}
}

func (r StatementUpdate) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	write(string(r.StatementID))
	write(strconv.FormatUint(r.ExpectedVersion, 10))
	writeStatement(write, r.Replacement)
	if !writeKey(write, r.IdempotencyKey) {
		write("\xff")
	}
}

func (r StatementDelete) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	write(string(r.StatementID))
	write(strconv.FormatUint(r.ExpectedVersion, 10))
	write(strconv.FormatBool(r.DetachFromRoles))
}

func (r RoleCreate) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	write(string(r.RoleID))
	write(r.Name)
	writeIDs(write, r.StatementIDs)
	if !writeKey(write, r.IdempotencyKey) {
		write("\xff")
	}
}

func (r RoleUpdate) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	write(string(r.RoleID))
	write(strconv.FormatUint(r.ExpectedVersion, 10))
	write(r.Name)
	writeIDs(write, r.StatementIDs)
	if !writeKey(write, r.IdempotencyKey) {
		write("\xff")
	}
}

func (r RoleDelete) canonical(write func(string)) {
	writeSubject(write, r.Actor)
	write(string(r.RoleID))
	write(strconv.FormatUint(r.ExpectedVersion, 10))
	write(string(r.Replacement))
}

// intentAuthority is a fixed public HMAC authority for the request key digest
// inside the intent. It only canonicalizes the opaque key; it is not a secret
// and the intent is not proof of anything by itself.
var intentAuthority = sha256.Sum256([]byte("identity.platform.intent-key.v1"))

// RequestIntent is the digest that binds a platform administrator admission
// to one exact request: the operation, the control-plane tenant, the actor,
// every request field and the request key when there is one. The route binds
// the admission to it; the owner's in-Work recheck must compare it with the
// request it executes.
func RequestIntent(tenant identity.TenantID, r Request) ([32]byte, error) {
	if tenant == "" || r == nil {
		return [32]byte{}, identityhttp.ErrInvalidInput
	}
	h := sha256.New()
	write := func(part string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(part))))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(part))
	}
	write("identity.platform.intent.v1")
	write(r.operation())
	write(string(tenant))
	r.canonical(write)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}
