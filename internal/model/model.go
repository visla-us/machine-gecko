// Package model defines the JSON report emitted by gecko.
package model

const SchemaVersion = 2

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

// Core is the deterministic factual inventory collected from the machine:
// persistence items, non-system processes, listeners, privacy grants, remote
// access, accounts and integrity state. Both the terminal display and an Agent
// consume these inventories directly instead of relying only on fixed rules.
type Core struct {
	Accounts    CoreAccounts    `json:"accounts"`
	Remote      CoreRemote      `json:"remote"`
	Listeners   CoreListeners   `json:"listeners"`
	Outbound    CoreOutbound    `json:"outbound"`
	Persistence CorePersistence `json:"persistence"`
	Processes   CoreProcesses   `json:"processes"`
	Privacy     CorePrivacy     `json:"privacy"`
	Clipboard   CoreClipboard   `json:"clipboard"`
	Apps        CoreApps        `json:"apps"`
	Resources   CoreResources   `json:"resources"`
	Integrity   CoreIntegrity   `json:"integrity"`
}

type CoreAccounts struct {
	LocalUsers         []string `json:"local_users"`
	AdminMembers       []string `json:"admin_members"`
	GuestEnabled       *bool    `json:"guest_enabled,omitempty"`
	AutoLoginUser      string   `json:"auto_login_user,omitempty"`
	SudoersChecked     bool     `json:"sudoers_checked"`
	SudoersNopasswd    int      `json:"sudoers_nopasswd"`
	SudoersRules       []string `json:"sudoers_rules,omitempty"`
	RemoteLogins       int      `json:"remote_logins"`
	RemoteLoginSamples []string `json:"remote_login_samples,omitempty"`
	FailedLogins       int      `json:"failed_logins,omitempty"`
	FailedLoginsRead   bool     `json:"failed_logins_read,omitempty"`
	FailedLoginSamples []string `json:"failed_login_samples,omitempty"`
}

type CoreRemote struct {
	RemoteLoginEnabled     *bool             `json:"remote_login_enabled,omitempty"`
	SSHDListening          []string          `json:"sshd_listening"`
	SSHDConfig             map[string]string `json:"sshd_config,omitempty"`
	AuthorizedKeys         int               `json:"authorized_keys"`
	SSHPermissionsOK       *bool             `json:"ssh_permissions_ok,omitempty"`
	SSHProxyCommands       []string          `json:"ssh_proxy_commands,omitempty"`
	RemoteDesktopRunning   []string          `json:"remote_desktop_running"`
	RemoteDesktopInstalled []string          `json:"remote_desktop_installed"`
}

type CoreListenerItem struct {
	Addr      string `json:"addr"`
	Port      int    `json:"port"`
	PID       int    `json:"pid"`
	Process   string `json:"process,omitempty"`
	Exe       string `json:"exe,omitempty"`
	Parent    string `json:"parent,omitempty"`
	CMDLine   string `json:"cmdline,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	ServedDir string `json:"served_dir,omitempty"`
	Uptime    string `json:"uptime,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Severity  string `json:"severity"`
	Kind      string `json:"kind,omitempty"`
}

type CoreListeners struct {
	Total       int                `json:"total"`
	Loopback    int                `json:"loopback"`
	NonLoopback int                `json:"non_loopback"`
	Items       []CoreListenerItem `json:"items"`
}

// CoreOutbound summarizes active non-loopback established TCP connections
// grouped by process so humans and LLMs can spot unexpected outbound traffic.
type CoreOutbound struct {
	Total     int             `json:"total"`
	Loopback  int             `json:"loopback"`
	Items     []OutboundGroup `json:"items,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
}

// OutboundGroup aggregates established non-loopback TCP connections for one PID.
type OutboundGroup struct {
	PID        int      `json:"pid"`
	Process    string   `json:"process"`
	Exe        string   `json:"exe,omitempty"`
	Parent     string   `json:"parent,omitempty"`
	Count      int      `json:"count"`
	Remotes    []string `json:"remotes"`
	Uptime     string   `json:"uptime,omitempty"`
	Flagged    bool     `json:"flagged,omitempty"`
	FlagReason string   `json:"flag_reason,omitempty"`
}

type CorePersistence struct {
	LaunchItems     int `json:"launch_items,omitempty"`
	BTMItems        int `json:"btm_items,omitempty"`
	CronEntries     int `json:"cron_entries"`
	PeriodicScripts int `json:"periodic_scripts,omitempty"`
	SystemdUnits    int `json:"systemd_units,omitempty"`
	SystemdTimers   int `json:"systemd_timers,omitempty"`
	XDGAutostart    int `json:"xdg_autostart,omitempty"`
	// Items is the inventory itself: every startup entry and scheduled task
	// that was inspected, not just the ones flagged by offline rules.
	Items          []PersistenceItem   `json:"items,omitempty"`
	ItemsTruncated bool                `json:"items_truncated,omitempty"`
	AuthorizedKeys []AuthorizedKeyItem `json:"authorized_keys,omitempty"`
}

// PersistenceItem is one startup entry or scheduled task seen during the scan.
type PersistenceItem struct {
	Kind        string   `json:"kind"` // launchd, btm, cron, periodic, login_hook, systemd, systemd_timer, xdg_autostart, at
	Name        string   `json:"name"`
	Scope       string   `json:"scope,omitempty"`        // user / system
	Path        string   `json:"path,omitempty"`         // plist / unit / desktop file or source
	Program     string   `json:"program,omitempty"`      // executable or command
	Args        string   `json:"args,omitempty"`         // command arguments (when separated from Program)
	Schedule    string   `json:"schedule,omitempty"`     // cron schedule or start interval
	RunAtLoad   bool     `json:"run_at_load,omitempty"`  // launchd RunAtLoad
	Disabled    bool     `json:"disabled,omitempty"`     // launchd Disabled
	Signature   string   `json:"signature,omitempty"`    // signed / adhoc / unsigned / invalid / unknown
	Signer      string   `json:"signer,omitempty"`       // codesign Authority
	TeamID      string   `json:"team_id,omitempty"`      // codesign TeamIdentifier
	VerifyError string   `json:"verify_error,omitempty"` // codesign --verify failure detail
	ScriptHits  []string `json:"script_hits,omitempty"`  // notable lines extracted from target script
	Flagged     bool     `json:"flagged,omitempty"`      // an offline rule signal was raised for this entry
	FlagReason  string   `json:"flag_reason,omitempty"`  // objective reason for Flagged
}

// AuthorizedKeyItem is metadata for one SSH public key entry. Key material is
// never recorded.
type AuthorizedKeyItem struct {
	File    string   `json:"file"`
	KeyType string   `json:"key_type"`
	Comment string   `json:"comment,omitempty"`
	Options []string `json:"options,omitempty"`
}

// CoreProcesses holds a deduplicated summary of running non-system/third-party
// executables so humans and LLMs can inspect what is actually running without
// drowning in hundreds of built-in OS daemons.
type CoreProcesses struct {
	Total         int              `json:"total"`
	SystemSkipped int              `json:"system_skipped,omitempty"`
	Items         []ProcessSummary `json:"items,omitempty"`
	Truncated     bool             `json:"truncated,omitempty"`
}

// ProcessSummary aggregates running processes sharing the same executable path.
type ProcessSummary struct {
	Name        string `json:"name"`
	Exe         string `json:"exe"`
	Parent      string `json:"parent,omitempty"`
	Count       int    `json:"count"`
	PIDs        []int  `json:"pids,omitempty"`
	CMDLine     string `json:"cmdline,omitempty"`
	Uptime      string `json:"uptime,omitempty"`
	Signature   string `json:"signature,omitempty"`
	Signer      string `json:"signer,omitempty"`
	TeamID      string `json:"team_id,omitempty"`
	VerifyError string `json:"verify_error,omitempty"`
	Flagged     bool   `json:"flagged,omitempty"`
	FlagReason  string `json:"flag_reason,omitempty"`
}

// CorePrivacy holds the factual macOS TCC privacy grants inventory.
type CorePrivacy struct {
	Checked bool           `json:"checked"`
	Grants  []PrivacyGrant `json:"grants,omitempty"`
}

// PrivacyGrant lists clients granted one sensitive macOS TCC permission.
type PrivacyGrant struct {
	Service string   `json:"service"`
	Label   string   `json:"label"`
	Count   int      `json:"count"`
	Clients []string `json:"clients"`
}

// CoreClipboard holds factual metadata about clipboard managers, local
// clipboard history files (size/permissions/mtime only — contents are never
// read) and background clipboard-watching commands.
type CoreClipboard struct {
	Running      []ClipboardTool    `json:"running,omitempty"`
	Installed    []string           `json:"installed,omitempty"`
	HistoryFiles []ClipboardHistory `json:"history_files,omitempty"`
	Watchers     []ClipboardWatcher `json:"watchers,omitempty"`
}

type ClipboardTool struct {
	Name     string `json:"name"`
	Category string `json:"category"` // "manager" or "launcher"
	PID      int    `json:"pid"`
	Exe      string `json:"exe,omitempty"`
	Parent   string `json:"parent,omitempty"`
	Uptime   string `json:"uptime,omitempty"`
}

type ClipboardHistory struct {
	Tool      string `json:"tool"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Mode      string `json:"mode"`
	ModTime   string `json:"mod_time,omitempty"`
	LoosePerm bool   `json:"loose_perm,omitempty"`
}

type ClipboardWatcher struct {
	PID     int    `json:"pid"`
	Process string `json:"process"`
	Exe     string `json:"exe,omitempty"`
	Parent  string `json:"parent,omitempty"`
	CMDLine string `json:"cmdline,omitempty"`
	Uptime  string `json:"uptime,omitempty"`
	Reason  string `json:"reason"`
}

// CoreApps summarizes installed macOS application bundles and their code
// signature status so humans and LLMs can spot unsigned, adhoc, tampered or
// unfamiliar apps without relying on a fixed tool-name blocklist.
type CoreApps struct {
	Total             int            `json:"total,omitempty"`
	UnsignedOrInvalid int            `json:"unsigned_or_invalid,omitempty"`
	Items             []InstalledApp `json:"items,omitempty"`
	Truncated         bool           `json:"truncated,omitempty"`
}

// InstalledApp describes one installed application bundle.
type InstalledApp struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Signature   string `json:"signature,omitempty"`
	Signer      string `json:"signer,omitempty"`
	TeamID      string `json:"team_id,omitempty"`
	VerifyError string `json:"verify_error,omitempty"`
}

// SystemExtensionItem describes one macOS System Extension reported by
// `systemextensionsctl list`.
type SystemExtensionItem struct {
	Category string `json:"category,omitempty"`
	BundleID string `json:"bundle_id"`
	Name     string `json:"name,omitempty"`
	TeamID   string `json:"team_id,omitempty"`
	State    string `json:"state,omitempty"`
	Enabled  bool   `json:"enabled,omitempty"`
}

// CoreResources summarizes system load, disk usage and Top-N resource
// consumers (aggregated by executable) across CPU, memory, network traffic and
// disk I/O so humans and LLMs can spot miners, data exfiltration or runaway
// processes alongside signature and path context.
type CoreResources struct {
	LoadAvg      string                `json:"load_avg,omitempty"`
	Disks        []DiskUsage           `json:"disks,omitempty"`
	TopCPU       []ProcessResourceItem `json:"top_cpu,omitempty"`
	TopMemory    []ProcessResourceItem `json:"top_memory,omitempty"`
	TopNetwork   []ProcessTrafficItem  `json:"top_network,omitempty"`
	TopDiskIO    []ProcessDiskIOItem   `json:"top_disk_io,omitempty"`
	NetInterface []NetInterfaceTraffic `json:"net_interfaces,omitempty"`
}

type DiskUsage struct {
	Mount   string  `json:"mount"`
	TotalGB float64 `json:"total_gb"`
	UsedGB  float64 `json:"used_gb"`
	UsedPct float64 `json:"used_pct"`
}

type ProcessResourceItem struct {
	Name       string  `json:"name"`
	Exe        string  `json:"exe,omitempty"`
	Count      int     `json:"count"`
	PIDs       []int   `json:"pids,omitempty"`
	CPUPct     float64 `json:"cpu_pct,omitempty"`
	CPUTimeSec int64   `json:"cpu_time_sec,omitempty"`
	AvgCPUPct  float64 `json:"avg_cpu_pct,omitempty"`
	RSSMB      float64 `json:"rss_mb,omitempty"`
	Uptime     string  `json:"uptime,omitempty"`
	Signature  string  `json:"signature,omitempty"`
	Signer     string  `json:"signer,omitempty"`
	Flagged    bool    `json:"flagged,omitempty"`
	FlagReason string  `json:"flag_reason,omitempty"`
}

type ProcessTrafficItem struct {
	Name       string `json:"name"`
	Exe        string `json:"exe,omitempty"`
	Count      int    `json:"count"`
	PIDs       []int  `json:"pids,omitempty"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	Signature  string `json:"signature,omitempty"`
	Signer     string `json:"signer,omitempty"`
	Flagged    bool   `json:"flagged,omitempty"`
	FlagReason string `json:"flag_reason,omitempty"`
}

type ProcessDiskIOItem struct {
	Name       string `json:"name"`
	Exe        string `json:"exe,omitempty"`
	Count      int    `json:"count"`
	PIDs       []int  `json:"pids,omitempty"`
	ReadBytes  uint64 `json:"read_bytes"`
	WriteBytes uint64 `json:"write_bytes"`
}

type NetInterfaceTraffic struct {
	Name     string `json:"name"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
}

type CoreIntegrity struct {
	HostsEntries     int                   `json:"hosts_entries"`
	HostsHijacks     int                   `json:"hosts_hijacks"`
	HostsCustom      []string              `json:"hosts_custom,omitempty"`
	HostsHijackItems []string              `json:"hosts_hijack_items,omitempty"`
	ShellRCFlagged   int                   `json:"shell_rc_flagged"`
	ShellRCHits      []string              `json:"shell_rc_hits,omitempty"`
	Proxies          []string              `json:"proxies,omitempty"`
	CustomRootCAs    []string              `json:"custom_root_cas,omitempty"`
	SystemExtensions []SystemExtensionItem `json:"system_extensions,omitempty"`
	Profiles         []string              `json:"profiles,omitempty"`
	BaselineLoaded   bool                  `json:"baseline_loaded"`
	BaselineFiles    int                   `json:"baseline_files,omitempty"`
	BaselineChanges  int                   `json:"baseline_changes,omitempty"`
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
	DurationMS  int64  `json:"duration_ms"`
}

// CheckEvent is one completed check, emitted as soon as it finishes so a caller
// can stream results instead of waiting for the whole run. It carries the same
// per-check facts as Check plus the findings, posture items and scan counters
// produced by that check.
type CheckEvent struct {
	Type        string         `json:"type"` // always "check"
	Index       int            `json:"index"`
	Total       int            `json:"total"`
	ID          string         `json:"id"`
	Description string         `json:"description"`
	Status      string         `json:"status"`
	Reason      string         `json:"reason,omitempty"`
	Note        string         `json:"note,omitempty"`
	High        int            `json:"high"`
	Review      int            `json:"review"`
	Info        int            `json:"info"`
	DurationMS  int64          `json:"duration_ms"`
	Scanned     map[string]int `json:"scanned,omitempty"`
	Findings    []Finding      `json:"findings,omitempty"`
	Posture     []PostureItem  `json:"posture,omitempty"`
}

// Summary closes a streamed run.
type Summary struct {
	Type       string `json:"type"` // always "summary"
	Checks     int    `json:"checks"`
	High       int    `json:"high"`
	Review     int    `json:"review"`
	Info       int    `json:"info"`
	Skipped    int    `json:"skipped"`
	Noted      int    `json:"noted"`
	DurationMS int64  `json:"duration_ms"`
	ExitCode   int    `json:"exit_code"`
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
