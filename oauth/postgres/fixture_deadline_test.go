//go:build integration

package postgres

import "time"

// Fixture deadlines bound fixture setup and the ordinary calls a test makes,
// not a behaviour under test. They are generous so that a loaded host cannot
// expire setup work and surface it as an unknown commit. Each stays within its
// owner's configured maximum and keeps the nesting the owners require: a
// service bounds its coordinator, which bounds its steps. A test that asserts
// a deadline sets that bound explicitly beside the assertion.
const (
	// fixtureServiceDeadline bounds a native service call (owners allow 20s to 30s).
	fixtureServiceDeadline = 20 * time.Second
	// fixtureCoordinatorDeadline bounds one coordinator command; services
	// require it not to exceed their own deadline.
	fixtureCoordinatorDeadline = 15 * time.Second
	// fixtureStepDeadline bounds one store, issuer, session, risk or password
	// step (password repositories and verifiers allow 10s).
	fixtureStepDeadline = 10 * time.Second
	// fixtureAuditDeadline bounds decision-audit delivery (owners allow 5s).
	fixtureAuditDeadline = 5 * time.Second
	// fixtureSessionDeadline bounds session validation (owners allow 5s) and
	// the session store, which must not outlast its validation.
	fixtureSessionDeadline = 5 * time.Second
)
