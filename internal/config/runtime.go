package config

import "reflect"

// RuntimeView distinguishes persisted intent from listener/process settings.
// Only future-launch consent/language/visibility, admission rate caps, helper keys,
// their change records and the registration/target switches are hot.
// Unsupported limits remain restart-required; active streams are never evicted.
func RuntimeView(started, latest Document) (Document, []string) {
	effective := clone(started)
	effective.Revision = latest.Revision
	effective.Admin = latest.Admin
	effective.Helpers = append([]Helper{}, latest.Helpers...)
	effective.KeyChanges = append([]KeyChange{}, latest.KeyChanges...)
	effective.Registration = latest.Registration
	effective.Target = latest.Target
	effective.Launch.Consent = latest.Launch.Consent
	effective.Launch.Language = latest.Launch.Language
	effective.Launch.ShowTUI = latest.Launch.ShowTUI
	effective.Launch.NoticeZH = latest.Launch.NoticeZH
	effective.Launch.NoticeEN = latest.Launch.NoticeEN
	effective.Limits.MaxLoginAttemptsPerMinutePerSource = latest.Limits.MaxLoginAttemptsPerMinutePerSource
	effective.Limits.MaxRegistrationAttemptsPerMinutePerSource = latest.Limits.MaxRegistrationAttemptsPerMinutePerSource
	restart := []string{}
	if !reflect.DeepEqual(effective.Server, latest.Server) {
		restart = append(restart, "server")
	}
	if !reflect.DeepEqual(effective.TLS, latest.TLS) {
		restart = append(restart, "tls")
	}
	if effective.Infrastructure != latest.Infrastructure {
		restart = append(restart, "infrastructure")
	}
	if effective.Launch != latest.Launch {
		restart = append(restart, "launch.release")
	}
	if effective.Limits != latest.Limits {
		restart = append(restart, "limits")
	}
	if effective.Session != latest.Session {
		restart = append(restart, "session.transport")
	}
	if effective.Access != latest.Access {
		restart = append(restart, "access")
	}
	if effective.Visibility != latest.Visibility {
		restart = append(restart, "visibility")
	}
	if effective.TargetHistory != latest.TargetHistory || effective.TargetDownload != latest.TargetDownload || effective.Metrics != latest.Metrics {
		restart = append(restart, "target.defaults")
	}
	return effective, restart
}
