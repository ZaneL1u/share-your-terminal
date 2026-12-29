package integration

import "strings"

// headlessStateOnly accepts the fixed state lines a headless host writes to
// stderr (F4) and nothing else. Empty output is valid when the host stopped
// before it reached the waiting state.
func headlessStateOnly(stderr string) bool {
	if stderr == "" {
		return true
	}
	const sharing = "share-your-terminal: SHARING: this terminal accepts remote control until stopped; press Ctrl-C or end this process to stop"
	const connected = "share-your-terminal: CONNECTED: a controller is connected to this terminal"
	if !strings.HasSuffix(stderr, "\n") {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	for _, line := range lines {
		if line != sharing && line != connected {
			return false
		}
	}
	return lines[0] == sharing
}
