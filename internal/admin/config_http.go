package admin

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
	pe "github.com/ZaneL1u/share-your-terminal/internal/errors"
)

type launchDTO struct {
	Consent  string `json:"consent"`
	Language string `json:"language"`
	ShowTUI  bool   `json:"show_tui"`
	NoticeZH string `json:"notice_zh"`
	NoticeEN string `json:"notice_en"`
}

func launchView(l config.Launch) launchDTO {
	return launchDTO{l.Consent, l.Language, l.ShowTUI, l.NoticeZH, l.NoticeEN}
}

// Config DTO is intentionally closed: no account hashes, infrastructure, release
// launchers, network addresses, route identifiers or session material.
func (h *HTTP) configResponse(w http.ResponseWriter) {
	snapshot := h.account.config.Snapshot()
	latest := snapshot.Values()
	persisted := snapshot.DiskValues()
	effective, restart := config.RuntimeView(h.started, latest)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Revision          uint64    `json:"revision"`
		Persisted         launchDTO `json:"persisted"`
		Effective         launchDTO `json:"effective"`
		Restart           []string  `json:"restart_required"`
		Degraded          bool      `json:"degraded"`
		LoginLimit        uint64    `json:"login_limit"`
		RegistrationLimit uint64    `json:"registration_limit"`
	}{snapshot.Revision(), launchView(persisted.Launch), launchView(effective.Launch), restart, h.account.config.Degraded(), persisted.Limits.MaxLoginAttemptsPerMinutePerSource, persisted.Limits.MaxRegistrationAttemptsPerMinutePerSource})
}
func (h *HTTP) configRequest(w http.ResponseWriter, r *http.Request, entry login) {
	var change config.Change
	var e error
	snapshot := h.account.config.Snapshot()
	if r.URL.Path == "/api/config" {
		if r.Method != http.MethodPatch {
			refused(w, 405)
			return
		}
		fields, err := readFields(w, r, "expected_revision", "consent", "language", "show_tui", "notice_zh", "notice_en", "login_limit", "registration_limit")
		var revision, loginLimit, registrationLimit uint64
		var consent, language, noticeZH, noticeEN string
		var show bool
		if err != nil || json.Unmarshal(fields["expected_revision"], &revision) != nil || json.Unmarshal(fields["consent"], &consent) != nil || json.Unmarshal(fields["language"], &language) != nil || json.Unmarshal(fields["show_tui"], &show) != nil || json.Unmarshal(fields["notice_zh"], &noticeZH) != nil || json.Unmarshal(fields["notice_en"], &noticeEN) != nil || json.Unmarshal(fields["login_limit"], &loginLimit) != nil || json.Unmarshal(fields["registration_limit"], &registrationLimit) != nil {
			refused(w, 400)
			return
		}
		d := snapshot.DiskValues()
		d.Launch.Consent = consent
		d.Launch.Language = language
		d.Launch.ShowTUI = show
		d.Launch.NoticeZH = noticeZH
		d.Launch.NoticeEN = noticeEN
		d.Limits.MaxLoginAttemptsPerMinutePerSource = loginLimit
		d.Limits.MaxRegistrationAttemptsPerMinutePerSource = registrationLimit
		if d.Validate() != nil {
			refused(w, 400)
			return
		}
		change, e = h.account.updateAuthorizedConfig(r.Context(), entry.account, revision, snapshot.Digest(), d)
	} else {
		if r.Method != http.MethodPost {
			refused(w, 405)
			return
		}
		if _, e = readFields(w, r); e != nil {
			refused(w, 400)
			return
		}
		change, e = h.account.refreshAuthorized(r.Context(), entry.account, snapshot, r.URL.Path == "/api/config/recover")
	}
	if e != nil || !change.Published {
		status := 503
		if errors.Is(e, pe.New(pe.ConfigConflict)) {
			status = 409
		}
		if errors.Is(e, ErrAccount) {
			status = 401
		}
		refused(w, status)
		return
	}
	h.configResponse(w)
}
