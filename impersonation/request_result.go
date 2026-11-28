package impersonation

// RequestResult is the original committed pending grant, not its current
// status, an approval, or permission to start impersonating. Its zero value
// is invalid. It is a native result; transports must select safe fields rather
// than projecting the original request or private reason.
type RequestResult struct {
	Grant Grant
}
