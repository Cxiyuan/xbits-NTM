package consoleauth

import (
	"fmt"
	"time"
)

// SSHMaintenanceState is the persistent root SSH maintenance window. It lives
// inside state.json (root-owned 0600) and is only ever written by the helper.
type SSHMaintenanceState struct {
	Enabled            bool       `json:"enabled"`
	OpenedAt           *time.Time `json:"opened_at,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	OpenedBy           string     `json:"opened_by,omitempty"`
	LastAutoDisabledAt *time.Time `json:"last_auto_disabled_at,omitempty"`
	LastTransitionAt   *time.Time `json:"last_transition_at,omitempty"`
	Revision           int64      `json:"revision"`
	LastError          string     `json:"last_error,omitempty"`
	DisablePending     bool       `json:"disable_pending,omitempty"`
	// EnablePending is the persisted ENABLING intent: it is written before the
	// first privileged step of ssh-enable and cleared only after the open
	// transaction commits. A crash in between leaves the flag set, so the 1
	// minute reconciler and the boot guard close the window instead of trusting
	// a half-applied state.
	EnablePending bool `json:"enable_pending,omitempty"`
}

// SSHStatus is the frozen GET /v1/system/ssh-maintenance response body.
type SSHStatus struct {
	Enabled            bool       `json:"enabled"`
	RootPasswordLogin  bool       `json:"root_password_login"`
	ExpiresAt          *time.Time `json:"expires_at"`
	OpenedAt           *time.Time `json:"opened_at"`
	OpenedBy           *string    `json:"opened_by"`
	LastAutoDisabledAt *time.Time `json:"last_auto_disabled_at"`
	ServerTime         time.Time  `json:"server_time"`
	Revision           int64      `json:"revision"`
	DisablePending     bool       `json:"disable_pending"`
}

// Expired reports whether the window is enabled but past its expiry.
func (state SSHMaintenanceState) Expired(now time.Time) bool {
	return state.Enabled && state.ExpiresAt != nil && !now.Before(*state.ExpiresAt)
}

// Active reports whether root password SSH should currently be open. A pending
// (half-applied) open or close never counts as an open window.
func (state SSHMaintenanceState) Active(now time.Time) bool {
	if state.EnablePending || state.DisablePending {
		return false
	}
	return state.Enabled && state.ExpiresAt != nil && now.Before(*state.ExpiresAt)
}

// Pending reports whether a transition was interrupted and must be settled
// closed by the reconciler or the boot guard.
func (state SSHMaintenanceState) Pending() bool {
	return state.EnablePending || state.DisablePending
}

// Status builds the frozen response body; server_time is authoritative for the
// client countdown.
func (state SSHMaintenanceState) Status(now time.Time) SSHStatus {
	status := SSHStatus{
		Enabled:            state.Enabled,
		RootPasswordLogin:  state.Active(now),
		ExpiresAt:          state.ExpiresAt,
		OpenedAt:           state.OpenedAt,
		LastAutoDisabledAt: state.LastAutoDisabledAt,
		ServerTime:         now.UTC(),
		Revision:           state.Revision,
		DisablePending:     state.DisablePending,
	}
	if state.OpenedBy != "" {
		openedBy := state.OpenedBy
		status.OpenedBy = &openedBy
	}
	return status
}

// SSHDropIn renders the managed sshd drop-in. The 00- prefix makes the xbits
// baseline win against cloud-init's 50- file (sshd uses the first occurrence of
// most keywords). Closing leaves the file in place with all gates set to no so
// the policy stays visible and auditable.
func SSHDropIn(enabled bool) []byte {
	permitRootLogin := "no"
	passwordAuthentication := "no"
	kbdInteractive := "no"
	if enabled {
		permitRootLogin = "yes"
		passwordAuthentication = "yes"
		kbdInteractive = "yes"
	}
	return []byte(fmt.Sprintf(`# Managed by the xbits probe console; do not edit by hand.
# Root SSH password login is time-boxed to at most 24h and closes automatically.
PermitRootLogin %s
PasswordAuthentication %s
KbdInteractiveAuthentication %s
ChallengeResponseAuthentication no
MaxAuthTries 3
LoginGraceTime 30
`, permitRootLogin, passwordAuthentication, kbdInteractive))
}

// SSHDropInHead returns the render for assertions/tests.
func SSHDropInHead(enabled bool) string { return string(SSHDropIn(enabled)) }
