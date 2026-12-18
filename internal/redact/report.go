package redact

import "gecko/internal/model"

// SanitizeReport applies the same secret redaction and size limits to every
// user-controlled string in a report. Findings are normally sanitized when
// constructed, but Core, Host, Posture and future fields must not bypass the
// output safety boundary.
func SanitizeReport(rep *model.Report) {
	if rep == nil {
		return
	}

	rep.Tool = Clean(rep.Tool)
	rep.Version = Clean(rep.Version)
	rep.CollectedAt = Clean(rep.CollectedAt)
	rep.Host.OS = Clean(rep.Host.OS)
	rep.Host.Version = Clean(rep.Host.Version)
	rep.Host.Arch = Clean(rep.Host.Arch)
	rep.Host.Hostname = Clean(rep.Host.Hostname)
	rep.Host.User = Clean(rep.Host.User)

	cleanStrings(rep.Core.Accounts.LocalUsers)
	cleanStrings(rep.Core.Accounts.AdminMembers)
	rep.Core.Accounts.AutoLoginUser = Clean(rep.Core.Accounts.AutoLoginUser)
	cleanStrings(rep.Core.Remote.SSHDListening)
	cleanStrings(rep.Core.Remote.RemoteDesktopRunning)
	cleanStrings(rep.Core.Remote.RemoteDesktopInstalled)
	for i := range rep.Core.Listeners.Items {
		it := &rep.Core.Listeners.Items[i]
		it.Addr = Clean(it.Addr)
		it.Process = Clean(it.Process)
		it.Exe = Clean(it.Exe)
		it.CMDLine = Clean(it.CMDLine)
		it.Cwd = Clean(it.Cwd)
		it.ServedDir = Clean(it.ServedDir)
		it.Uptime = Clean(it.Uptime)
		it.Severity = Clean(it.Severity)
		it.Kind = Clean(it.Kind)
	}

	for i := range rep.Checks {
		c := &rep.Checks[i]
		c.ID = Clean(c.ID)
		c.Description = Clean(c.Description)
		c.Status = Clean(c.Status)
		c.Reason = Clean(c.Reason)
		c.Note = Clean(c.Note)
	}
	for i := range rep.Posture {
		p := &rep.Posture[i]
		p.Name = Clean(p.Name)
		p.Status = Clean(p.Status)
		p.Detail = Clean(p.Detail)
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		f.Kind = Clean(f.Kind)
		f.Check = Clean(f.Check)
		f.Severity = Clean(f.Severity)
		f.Title = Clean(f.Title)
		f.Detail = Clean(f.Detail)
		f.Evidence = Evidence(f.Evidence)
	}
}

func cleanStrings(items []string) {
	for i := range items {
		items[i] = Clean(items[i])
	}
}
