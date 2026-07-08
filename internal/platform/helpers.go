package platform

import (
	"time"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

// AdminHelperDTO is the explicit helper key whitelist: display name, OpenSSH
// SHA256 fingerprint, enabled state and the time it was added. The public key
// text, session IDs, connection commands and target host keys are never part
// of it.
type AdminHelperDTO struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Enabled     bool   `json:"enabled"`
	AddedAt     string `json:"added_at"`
}

// AdminKeyChangeDTO is one bounded helper key change record: time, action and
// fingerprint only, exactly as persisted.
type AdminKeyChangeDTO struct {
	Time        string `json:"time"`
	Action      string `json:"action"`
	Fingerprint string `json:"fingerprint"`
}

// AdminHelpersDTO is the complete helper management view. Revision is the
// persisted configuration revision every mutation must name. KeyChanges is
// newest first; LastKeyChange is the newest record's time or null.
type AdminHelpersDTO struct {
	Revision          uint64              `json:"revision"`
	Helpers           []AdminHelperDTO    `json:"helpers"`
	KeyChanges        []AdminKeyChangeDTO `json:"key_changes"`
	LastKeyChange     *string             `json:"last_key_change"`
	RequireInvitation bool                `json:"require_invitation"`
	ShowHelpers       bool                `json:"show_helpers"`
	Degraded          bool                `json:"degraded"`
}

// Helpers copies the approved helper view from one persisted document. There is
// no raw document serialization path: only whitelisted fields are copied.
func Helpers(d config.Document, degraded bool) AdminHelpersDTO {
	out := AdminHelpersDTO{Revision: d.Revision, Helpers: make([]AdminHelperDTO, 0, len(d.Helpers)), KeyChanges: make([]AdminKeyChangeDTO, 0, len(d.KeyChanges)), RequireInvitation: d.Registration.RequireInvitation, ShowHelpers: d.Target.ShowHelpers, Degraded: degraded}
	for _, h := range d.Helpers {
		out.Helpers = append(out.Helpers, AdminHelperDTO{Name: h.Name, Fingerprint: h.Fingerprint(), Enabled: h.Enabled, AddedAt: stamp(h.AddedAt)})
	}
	for i := len(d.KeyChanges) - 1; i >= 0; i-- {
		c := d.KeyChanges[i]
		out.KeyChanges = append(out.KeyChanges, AdminKeyChangeDTO{Time: stamp(c.Time), Action: c.Action, Fingerprint: c.Fingerprint})
	}
	if len(out.KeyChanges) != 0 {
		last := out.KeyChanges[0].Time
		out.LastKeyChange = &last
	}
	return out
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
