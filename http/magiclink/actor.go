package magiclinkhttp

import identity "github.com/faustbrian/go-identity"

// validActorID applies the native magic-link bound on the configured actor at
// construction: 1..128 bytes of printable ASCII, the bound every native
// request and consume validates (magiclink/request.go:48,
// magiclink/consume.go:41). Authorization alone admits any non-empty ID, so
// without it a misconfigured actor would refuse every request instead.
func validActorID(id identity.ActorID) bool {
	return bounded(string(id), 128)
}
