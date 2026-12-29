package main

import (
	"net/http"
	"path/filepath"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	"github.com/ZaneL1u/share-your-terminal/internal/release"
)

// oneLineLaunch assembles GET /win and GET /mac (FR-060) for the configured
// public origin. The release files come from launch.release_directory and are
// verified (publisher key, manifest signatures, asset sizes and digests)
// before anything is offered; a missing or unverifiable directory leaves the
// routes answering 503 while the rest of the platform runs. Serving these
// scripts makes the platform the trust root for them, as the user accepted;
// `share-your-terminal-server launch` remains the stricter pinned-digest option.
//
// Future-launch consent, language and display are read per request through the
// runtime view, so a changed setting affects later scripts only.
func oneLineLaunch(d config.Document, configPath string, writer *config.Service) http.Handler {
	dir := d.Launch.ReleaseDirectory
	if !filepath.IsAbs(dir) {
		base := "."
		if configPath != "" {
			base = filepath.Dir(configPath)
		}
		if absolute, e := filepath.Abs(filepath.Join(base, dir)); e == nil {
			dir = absolute
		}
	}
	set, e := release.LoadReleaseDirectory(dir)
	if e != nil {
		set = nil
	}
	settings := func() (config.Launch, string) {
		v := d
		if writer != nil {
			v, _ = config.RuntimeView(d, writer.Snapshot().Values())
		}
		return v.Launch, v.TargetDownload.Mode
	}
	o, e := release.NewOneLine(strings.TrimSuffix(d.Server.PublicURL, "/"), set, settings)
	if e != nil {
		return nil
	}
	return o
}
