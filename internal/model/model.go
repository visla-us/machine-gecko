// Package model defines the JSON report emitted by gecko.
package model

const (
	SeverityHigh   = "high"
	SeverityReview = "review"
	SeverityInfo   = "info"
)

type Report struct {
	Schema      int            `json:"schema"`
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	CollectedAt string         `json:"collected_at"`
	Host        Host           `json:"host"`
	Core        Core           `json:"core"`
	Checks      []Check        `json:"checks"`
	Posture     []PostureItem  `json:"posture"`
	Findings    []Finding      `json:"findings"`
	Stats       map[string]int `json:"stats,omitempty"`
}

// Core is the deterministic system overview shown to the user before the
// detailed findings: accounts, remote access, listening ports and inventory.
type Core struct {
	Accounts    CoreAccounts    `json:"accounts"`
	Remote      CoreRemote      `json:"remote"`
	Listeners   CoreListeners   `json:"listeners"`
	Persistence CorePersistence `json:"persistence"`
	Integrity   CoreIntegrity   `json:"integrity"`
}

type CoreAccounts struct {
	LocalUsers       []string `json:"local_users"`
	AdminMembers     []string `json:"admin_members"`
	GuestEnabled     *bool    `json:"guest_enabled,omitempty"`
	AutoLoginUser    string   `json:"auto_login_user,omitempty"`
	SudoersChecked   bool     `json:"sudoers_checked"`
	SudoersNopasswd  int      `json:"sudoers_nopasswd"`
	RemoteLogins     int      `json:"remote_logins"`
	FailedLogins     int      `json:"failed_logins,omitempty"`
	FailedLoginsRead bool     `json:"failed_logins_read,omitempty"`
}

type CoreRemote struct {
	RemoteLoginEnabled     *bool    `json:"remote_login_enabled,omitempty"`
	SSHDListening          []string `json:"sshd_listening"`
	AuthorizedKeys         int      `json:"authorized_keys"`
	SSHPermissionsOK       *bool    `json:"ssh_permissions_ok,omitempty"`
	RemoteDesktopRunning   []string `json:"remote_desktop_running"`
	RemoteDesktopInstalled []string `json:"remote_desktop_installed"`
}

type CoreListenerItem struct {
	Addr      string `json:"addr"`
	Port      int    `json:"port"`
	PID       int    `json:"pid"`
	Process   string `json:"process,omitempty"`
	Exe       string `json:"exe,omitempty"`
	CMDLine   string `json:"cmdline,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	ServedDir string `json:"served_dir,omitempty"`
	Uptime    string `json:"uptime,omitempty"`
	Severity  string `json:"severity"`
	Kind      string `json:"kind,omitempty"`
}

type CoreListeners struct {
	Total       int                `json:"total"`
	Loopback    int                `json:"loopback"`
	NonLoopback int                `json:"non_loopback"`
	Items       []CoreListenerItem `json:"items"`
}

type CorePersistence struct {
	LaunchItems     int `json:"launch_items,omitempty"`
	BTMItems        int `json:"btm_items,omitempty"`
	CronEntries     int `json:"cron_entries"`
	PeriodicScripts int `json:"periodic_scripts,omitempty"`
	SystemdUnits    int `json:"systemd_units,omitempty"`
	SystemdTimers   int `json:"systemd_timers,omitempty"`
	XDGAutostart    int `json:"xdg_autostart,omitempty"`
}

type CoreIntegrity struct {
	HostsEntries   int  `json:"hosts_entries"`
	HostsHijacks   int  `json:"hosts_hijacks"`
	ShellRCFlagged int  `json:"shell_rc_flagged"`
	BaselineLoaded bool `json:"baseline_loaded"`
	BaselineFiles  int  `json:"baseline_files,omitempty"`
}

type Host struct {
	OS       string `json:"os"`
	Version  string `json:"version,omitempty"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
}

type Check struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Note        string `json:"note,omitempty"`
	Count       int    `json:"findings"`
	High        int    `json:"high"`
	Review      int    `json:"review"`
	Info        int    `json:"info"`
}

type PostureItem struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type Finding struct {
	Kind     string         `json:"kind"`
	Check    string         `json:"check"`
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Detail   string         `json:"detail,omitempty"`
	Evidence map[string]any `json:"evidence,omitempty"`
}
