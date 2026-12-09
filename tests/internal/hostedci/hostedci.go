// Package hostedci lets the hosted CI workflow declare, by name, host
// capabilities its runners do not provide, so the tests that need them are
// reported as not run there instead of failing on the runner itself.
//
// Outside such a declaration nothing changes: a developer machine or a native
// acceptance host still fails a test whose requirement is missing. A skipped
// test is never evidence that the behaviour passed; native acceptance covers it.
package hostedci

import (
	"os"
	"strings"
	"testing"
)

// Env lists the capabilities the hosted runner lacks, comma separated.
const Env = "SYT_HOSTED_CI_WITHOUT"

// Capabilities a workflow may declare absent.
const (
	// LinuxDocker is a Docker daemon running Linux containers.
	LinuxDocker = "linux-docker"
	// CleanPath is a product PATH (/usr/bin:/bin) without go, node or sshd.
	CleanPath = "clean-path"
	// SuiteTransferBudget is room for the 1 GiB two-way SFTP transfer inside
	// the race suite's shared 10-minute package budget. A slow runner that
	// declares it absent runs that transfer in a workflow step of its own.
	SuiteTransferBudget = "suite-transfer-budget"
)

// Without skips t when the hosted CI declared capability absent on this
// runner; otherwise it returns and the caller's strict requirement applies.
func Without(t testing.TB, capability string) {
	t.Helper()
	for _, declared := range strings.Split(os.Getenv(Env), ",") {
		if strings.TrimSpace(declared) == capability {
			t.Skipf("not run here: the hosted CI runner lacks %s; another CI job or step, or native acceptance, covers this test", capability)
		}
	}
}
