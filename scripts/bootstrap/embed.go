// Package bootstrap embeds the reviewed bootstrap script templates so that
// syt-server renders the one-line launch scripts from the same source the
// release tooling reads from disk. The templates are inert data here; only
// release.RenderBootstrap binds them to one publisher, version and target.
package bootstrap

import _ "embed"

//go:embed bootstrap.sh
var posix string

//go:embed bootstrap.ps1
var windows string

// POSIX returns a copy of the macOS and Linux bootstrap template.
func POSIX() []byte { return []byte(posix) }

// Windows returns a copy of the PowerShell bootstrap template.
func Windows() []byte { return []byte(windows) }
