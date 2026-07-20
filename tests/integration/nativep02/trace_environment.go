package main

import "strings"

// tracePowerShellEnvironment lets powershell.exe construct its own PS5 module
// path when Go was launched by PowerShell 7. It changes only the child copy.
// https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath
func tracePowerShellEnvironment(parent []string) []string {
	child := make([]string, 0, len(parent))
	for _, entry := range parent {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(key, "PSModulePath") {
			child = append(child, entry)
		}
	}
	return child
}
