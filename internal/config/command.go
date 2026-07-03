package config

// LookupEnv preserves explicitly empty environment variables for validation.
type LookupEnv func(string) (string, bool)

// Command assembles configuration for CLI entry points. Only the server reads
// SYT_CONFIG; clients consume local launch overrides, never platform secrets.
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
	o := Overrides{Environment: map[string]string{}, CLI: map[string]string{}, Switches: switches}
	for _, k := range []string{"SYT_PUBLIC_URL", "SYT_HTTP_LISTEN", "SYT_SSH_LISTEN", "SYT_SSH_ADVERTISE_HOST", "SYT_SSH_ADVERTISE_PORT", "SYT_TLS_MODE", "SYT_LANG", "SYT_DOWNLOAD_MODE", "SYT_CACHE_DIR"} {
		if v, ok := lookup(k); ok {
			o.Environment[k] = v
		}
	}
	path, present := "", false
	if server {
		path, present = lookup("SYT_CONFIG")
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
	o := Overrides{Environment: map[string]string{}, CLI: map[string]string{}}
	for _, k := range []string{"SYT_PUBLIC_URL", "SYT_HTTP_LISTEN", "SYT_SSH_LISTEN", "SYT_SSH_ADVERTISE_HOST", "SYT_SSH_ADVERTISE_PORT", "SYT_TLS_MODE", "SYT_LANG", "SYT_DOWNLOAD_MODE", "SYT_CACHE_DIR"} {
		if v, ok := lookup(k); ok {
			o.Environment[k] = v
		}
	}
	for k, v := range values {
		if k != "config" {
			o.CLI[k] = v
		}
	}
	return o
}
