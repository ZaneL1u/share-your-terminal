package bootstrap

import (
	"os"
	"runtime"
	"testing"
)

// TestMain drops PSModulePath on Windows before any Windows PowerShell 5.1
// child starts. A PowerShell 7 parent (the hosted runner's default shell)
// exports its own module path, and an inheriting powershell.exe then cannot
// autoload built-in modules such as Microsoft.PowerShell.Utility
// (Get-FileHash). Without the variable, PowerShell 5.1 builds its default
// path, the same remedy the product applies to the shells it starts.
func TestMain(m *testing.M) {
	if runtime.GOOS == "windows" {
		_ = os.Unsetenv("PSModulePath")
	}
	os.Exit(m.Run())
}
