package cli

func help(program Program, command Command) string {
	if command == "" {
		if program == Client {
			return "Usage: share-your-terminal <command> [options]\n\nCommands:\n  version      Print version\n  host         Consent-gated target session\n  cache clean  Clean unused cache assets\n\nUse share-your-terminal help <command> for command help.\nOptions: -h, --help; --version\n"
		}
		return "Usage: share-your-terminal-server <command> [options]\n\nCommands:\n  version  Print version\n  serve    Platform service\n  health   Platform health probe\n  admin    Local administration\n\nUse share-your-terminal-server help <command> for command help.\nOptions: -h, --help; --version\n"
	}
	if command == Version {
		return "Usage: " + string(program) + " version\n\nPrint version. Options: -h, --help\n"
	}
	if command == Cache || command == CacheClean {
		return "Usage: share-your-terminal cache clean [--cache-dir PATH]\n\nRemove unused verified release versions and orphaned stage/run directories owned by share-your-terminal under the per-user cache root (or PATH). Versions held by a running process and unknown or unsafe entries are kept and reported. A missing root succeeds silently.\nOptions: -h, --help\n"
	}
	usage := ""
	switch command {
	case Host:
		usage = "share-your-terminal host [--lang LANGUAGE] [--download-mode MODE] [--cache-dir PATH]"
	case CacheClean:
		usage = "share-your-terminal cache clean [--cache-dir PATH]"
	case Serve:
		usage = "share-your-terminal-server serve [--config PATH] [--public-url URL] [--http-listen ADDRESS] [--ssh-listen ADDRESS] [--ssh-advertise-host HOST] [--ssh-advertise-port PORT] [--tls-mode MODE]"
	case Health:
		usage = "share-your-terminal-server health [--config PATH]"
	case Admin:
		usage = "share-your-terminal-server admin [--config PATH]"
	}
	return "Usage: " + usage + "\n\nNot implemented in this build; exits 1 (UNSUPPORTED).\nOptions are parsed only; no runtime configuration is loaded.\nOptions: -h, --help\n"
}
