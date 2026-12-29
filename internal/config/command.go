package config

// LookupEnv preserves explicitly empty environment variables for validation.
type LookupEnv func(string) (string, bool)

// Command assembles configuration for CLI entry points. Only the server reads
// SHARE_YOUR_TERMINAL_CONFIG; clients consume local launch overrides, never platform secrets.
// Version/help should bypass this function. No files are created or modified.
func Command(server bool, values map[string]string, switches map[string]bool, lookup LookupEnv) (Snapshot, error) {
	return command(server, values, switches, lookup, false)
}

// CommandInput previews deliberately supplied startup input without publishing it.
// OpenInput must durably convert it before any listener is started.
func CommandInput(server bool, values map[string]string, switches map[string]bool, lookup LookupEnv) (Snapshot, error) {
	return command(server, values, switches, lookup, true)
}

func command(server bool, values map[string]string, switches map[string]bool, lookup LookupEnv, input bool) (Snapshot, error) {
	o := Overrides{CLI: map[string]string{}, Switches: switches}
	o.Environment = commandEnvironment(lookup)
	path, present := "", false
	if server {
		path, present = ConfigPath(lookup)
	}
	for k, v := range values {
		if k == "config" {
			path, present = v, true
		} else {
			o.CLI[k] = v
		}
	}
	var data []byte
	if present {
		if !safeText(path, 4096) {
			return Snapshot{}, invalid()
		}
		b, _, e := (OSStore{}).Read(path)
		if e != nil {
			return Snapshot{}, invalid()
		}
		data = b
	}
	if input && data != nil {
		s, _, e := parseInput(data, o)
		return s, e
	}
	return Load(data, o)
}

// CommandOverrides copies explicitly present server overrides for its sole writer.
func CommandOverrides(values map[string]string, lookup LookupEnv) Overrides {
	o := Overrides{CLI: map[string]string{}}
	o.Environment = commandEnvironment(lookup)
	for k, v := range values {
		if k != "config" {
			o.CLI[k] = v
		}
	}
	return o
}

const environmentPrefix = "SHARE_YOUR_TERMINAL_"

// ConfigPath prefers the full variable name, even when explicitly empty.
func ConfigPath(lookup LookupEnv) (string, bool) {
	return lookup.setting("CONFIG")
}

func (lookup LookupEnv) setting(key string) (string, bool) {
	if value, ok := lookup(environmentPrefix + key); ok {
		return value, true
	}
	return lookup("SYT_" + key)
}

func commandEnvironment(lookup LookupEnv) map[string]string {
	env := map[string]string{}
	for _, key := range []string{"PUBLIC_URL", "HTTP_LISTEN", "SSH_LISTEN", "SSH_ADVERTISE_HOST", "SSH_ADVERTISE_PORT", "TLS_MODE", "LANG", "DOWNLOAD_MODE", "CACHE_DIR"} {
		if value, ok := lookup.setting(key); ok {
			env[environmentPrefix+key] = value
		}
	}
	return env
}
