package scimhttp

// ManagedCursorShape reports whether raw is a managed connection list
// cursor the handler admits, so tests check cursors against the handler's
// own rule instead of a copy of it.
func ManagedCursorShape(raw string) bool { return managedCursorShape(raw) }
