// Package errors defines stable, content-free product failures and retry policy.
package errors

import "errors"

// Code is a stable machine-readable failure category.
type Code string

// Stable product error codes contain no user-controlled text.
const (
	InvalidConfig           Code = "INVALID_CONFIG"
	ConfigConflict          Code = "CONFIG_CONFLICT"
	ConfigIO                Code = "CONFIG_IO"
	ConfigDurabilityUnknown Code = "CONFIG_DURABILITY_UNKNOWN"
	ConsentRequired         Code = "CONSENT_REQUIRED"
	Unauthorized            Code = "UNAUTHORIZED"
	ResourceLimit           Code = "RESOURCE_LIMIT"
	ProtocolVersion         Code = "PROTOCOL_VERSION"
	TransportLost           Code = "TRANSPORT_LOST"
	OperationUnknown        Code = "OPERATION_UNKNOWN"
	UnsupportedPlatform     Code = "UNSUPPORTED_PLATFORM"
	Cancelled               Code = "CANCELLED"
	Internal                Code = "INTERNAL"
)

// RetryClass identifies an operation's explicit retry contract.
type RetryClass string

// Only the two named safe classes can ever be retried.
const (
	Never              RetryClass = "NEVER"
	TransientTransport RetryClass = "TRANSIENT_TRANSPORT"
	IdempotentFetch    RetryClass = "IDEMPOTENT_FETCH"
)

// ProductError exposes only a stable code and fixed hint. Underlying OS/parser
// diagnostics are intentionally not attached: wrapping would leak paths/secrets.
type ProductError struct {
	code  Code
	retry RetryClass
}

// New constructs a known safe error. Unknown codes fail closed as Internal.
func New(code Code) *ProductError {
	if hint(code) == "" {
		code = Internal
	}
	return &ProductError{code: code, retry: Never}
}

// Transport constructs an explicitly retryable lost-transport error.
func Transport(class RetryClass) *ProductError {
	e := New(TransportLost)
	if class == TransientTransport || class == IdempotentFetch {
		e.retry = class
	}
	return e
}

// Error returns fixed text suitable for local diagnostic display.
func (e *ProductError) Error() string { return string(e.code) + ": " + hint(e.code) }

// Code returns the stable failure code.
func (e *ProductError) Code() Code { return e.code }

// RetryClass returns the explicit operation category.
func (e *ProductError) RetryClass() RetryClass { return e.retry }

// Is compares stable error codes for errors.Is.
func (e *ProductError) Is(other error) bool {
	v, ok := other.(*ProductError)
	return ok && v.code == e.code
}

// CanRetry requires both a retryable failure and a safe operation classification.
// Writes, exec, authorization and unknown-result operations must pass Never.
func CanRetry(err error, operation RetryClass) bool {
	var e *ProductError
	return errors.As(err, &e) && e.code == TransportLost && e.retry == operation && (operation == TransientTransport || operation == IdempotentFetch)
}
func hint(c Code) string {
	switch c {
	case InvalidConfig:
		return "invalid configuration"
	case ConfigConflict:
		return "configuration changed; reread before updating"
	case ConfigIO:
		return "configuration storage failed"
	case ConfigDurabilityUnknown:
		return "configuration durability unknown; controlled recovery required"
	case ConsentRequired:
		return "local authorization required"
	case Unauthorized:
		return "authentication or policy rejected"
	case ResourceLimit:
		return "resource capacity unavailable"
	case ProtocolVersion:
		return "unsupported protocol"
	case TransportLost:
		return "transport disconnected"
	case OperationUnknown:
		return "operation result unknown; do not replay"
	case UnsupportedPlatform:
		return "platform operation unsupported"
	case Cancelled:
		return "operation cancelled"
	case Internal:
		return "operation failed"
	}
	return ""
}
