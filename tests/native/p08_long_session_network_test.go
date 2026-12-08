package native_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"github.com/ZaneL1u/share-your-terminal/tests/native/p08soak"
)

func p08SoakNetworkBoundaries(t *testing.T) {
	t.Helper()
	t.Run("network-observation-boundaries", func(t *testing.T) {
		parent, e := filepath.EvalSymlinks(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		dir := p05Directory(t, parent, "private")
		network := "synthetic-owned-network"
		baseline := `{"Networks":{"synthetic-owned-network":{"IPAddress":"172.29.0.2"}},"Ports":{"2222/tcp":[{"HostIP":"127.0.0.1","HostPort":"45001"}],"45002/tcp":[{"HostIP":"127.0.0.1","HostPort":"45002"}]}}`
		// WritePrivate makes the current user the owner (an elevated Windows
		// token would otherwise leave Administrators as owner); it creates
		// exclusively, so a rewrite removes the previous fixture first.
		write := func(name, text string) {
			_ = os.Remove(filepath.Join(dir, name))
			if controller.WritePrivate(filepath.Join(dir, name), []byte(text)) != nil {
				t.Fatal("synthetic network fixture")
			}
		}
		reset := func() {
			write("network-before.json", baseline)
			write("network-after.json", baseline)
			write("network-disconnected.json", `{"Networks":{},"Ports":{}}`)
			write("network-loss.json", `{"Observed":"2026-01-01T00:00:00Z","Error":"synthetic observed transport loss"}`)
		}
		reset()
		if p08soak.ValidateNetworkEvidence(dir, network) != nil {
			t.Fatal("positive raw network fixture")
		}
		for _, kind := range []string{"different-ip", "public-ip", "public-bind", "port-drift", "not-disconnected", "empty-loss", "bad-time", "malformed"} {
			t.Run(kind, func(t *testing.T) {
				reset()
				switch kind {
				case "different-ip":
					var v map[string]any
					json.Unmarshal([]byte(baseline), &v)
					v["Networks"] = map[string]any{network: map[string]any{"IPAddress": "172.29.0.3"}}
					raw, _ := json.Marshal(v)
					write("network-after.json", string(raw))
				case "public-ip":
					write("network-before.json", `{"Networks":{"synthetic-owned-network":{"IPAddress":"8.8.8.8"}},"Ports":{}}`)
				case "public-bind":
					write("network-before.json", `{"Networks":{"synthetic-owned-network":{"IPAddress":"172.29.0.2"}},"Ports":{"2222/tcp":[{"HostIP":"0.0.0.0","HostPort":"45001"}]}}`)
				case "port-drift":
					write("network-after.json", `{"Networks":{"synthetic-owned-network":{"IPAddress":"172.29.0.2"}},"Ports":{}}`)
				case "not-disconnected":
					write("network-disconnected.json", baseline)
				case "empty-loss":
					write("network-loss.json", `{"Observed":"2026-01-01T00:00:00Z","Error":""}`)
				case "bad-time":
					write("network-loss.json", `{"Observed":"later","Error":"loss"}`)
				case "malformed":
					write("network-after.json", `{"Networks":`)
				}
				if p08soak.ValidateNetworkEvidence(dir, network) == nil {
					t.Fatal("invalid network evidence accepted")
				}
			})
		}
	})
}
