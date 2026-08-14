package errors

import (
	"errors"
	"fmt"
	"testing"
)

func TestRetryPolicy(t *testing.T) {
	for _, c := range []Code{InvalidConfig, ConfigConflict, ConfigIO, ConfigDurabilityUnknown, ConsentRequired, Unauthorized, ResourceLimit, ProtocolVersion, OperationUnknown, UnsupportedPlatform, Cancelled, Internal} {
		e := New(c)
		if !errors.Is(fmt.Errorf("wrapper: %w", e), New(c)) {
			t.Fatal("classification")
		}
		for _, class := range []RetryClass{Never, TransientTransport, IdempotentFetch} {
			if CanRetry(e, class) {
				t.Fatal("unsafe retry")
			}
		}
	}
	for _, class := range []RetryClass{TransientTransport, IdempotentFetch} {
		if !CanRetry(Transport(class), class) || CanRetry(Transport(class), Never) {
			t.Fatal("retry policy")
		}
	}
	if New(Code("synthetic-secret")).Error() != "INTERNAL: operation failed" {
		t.Fatal("unsafe error")
	}
}
