package main

import (
	"strconv"
	"unicode/utf8"
)

const maxNativeScriptBytes = 128 << 10

// framedPowerShell consumes the caller's exact bounded UTF-8 source bytes, not
// stdin EOF. Only public length/digest metadata enter argv; the entire script
// remains stdin. Invalid or incomplete input is rejected before ScriptBlock.
func framedPowerShell(script []byte) (string, error) {
	if len(script) == 0 || len(script) > maxNativeScriptBytes || !utf8.Valid(script) {
		return "", errEvidence
	}
	return framedMetadata(len(script), digest(script))
}

func framedMetadata(size int, sha string) (string, error) {
	if size <= 0 || size > maxNativeScriptBytes || !hexValue(sha, 64) {
		return "", errEvidence
	}
	wrapper := `$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$n=` + strconv.Itoa(size) + `;$expected='` + sha + `';$bytes=New-Object byte[] $n;$read=0;$stream=[Console]::OpenStandardInput();while($read -lt $n){$count=$stream.Read($bytes,$read,$n-$read);if($count -le 0){exit 4};$read+=$count};$sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()};if($actual -ne $expected){exit 4};try{$text=([Text.UTF8Encoding]::new($false,$true)).GetString($bytes)}catch{exit 4};& ([ScriptBlock]::Create($text))`
	return encodedPowerShell(wrapper), nil
}
