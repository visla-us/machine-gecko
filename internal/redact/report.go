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
	cleanStrings(rep.Core.Accounts.SudoersRules)
	cleanStrings(rep.Core.Accounts.RemoteLoginSamples)
	cleanStrings(rep.Core.Accounts.FailedLoginSamples)

	cleanStrings(rep.Core.Remote.SSHDListening)
	cleanStringMap(rep.Core.Remote.SSHDConfig)
	cleanStrings(rep.Core.Remote.SSHProxyCommands)
	cleanStrings(rep.Core.Remote.RemoteDesktopRunning)
	cleanStrings(rep.Core.Remote.RemoteDesktopInstalled)

	for i := range rep.Core.Listeners.Items {
		it := &rep.Core.Listeners.Items[i]
		it.Addr = Clean(it.Addr)
		it.Process = Clean(it.Process)
		it.Exe = Clean(it.Exe)
		it.Parent = Clean(it.Parent)
		it.CMDLine = Clean(it.CMDLine)
		it.Cwd = Clean(it.Cwd)
		it.ServedDir = Clean(it.ServedDir)
		it.Uptime = Clean(it.Uptime)
		it.Tag = Clean(it.Tag)
		it.Severity = Clean(it.Severity)
		it.Kind = Clean(it.Kind)
	}

	for i := range rep.Core.Outbound.Items {
		ob := &rep.Core.Outbound.Items[i]
		ob.Process = Clean(ob.Process)
		ob.Exe = Clean(ob.Exe)
		ob.Parent = Clean(ob.Parent)
		cleanStrings(ob.Remotes)
		ob.Uptime = Clean(ob.Uptime)
		ob.FlagReason = Clean(ob.FlagReason)
	}

	for i := range rep.Core.Persistence.Items {
		it := &rep.Core.Persistence.Items[i]
		it.Kind = Clean(it.Kind)
		it.Name = Clean(it.Name)
		it.Scope = Clean(it.Scope)
		it.Path = Clean(it.Path)
		it.Program = Clean(it.Program)
		it.Args = Clean(it.Args)
		it.Schedule = Clean(it.Schedule)
		it.Signature = Clean(it.Signature)
		it.Signer = Clean(it.Signer)
		it.TeamID = Clean(it.TeamID)
		it.VerifyError = Clean(it.VerifyError)
		cleanStrings(it.ScriptHits)
		it.FlagReason = Clean(it.FlagReason)
	}
	for i := range rep.Core.Persistence.AuthorizedKeys {
		k := &rep.Core.Persistence.AuthorizedKeys[i]
		k.File = Clean(k.File)
		k.KeyType = Clean(k.KeyType)
		k.Comment = Clean(k.Comment)
		cleanStrings(k.Options)
	}

	for i := range rep.Core.Processes.Items {
		p := &rep.Core.Processes.Items[i]
		p.Name = Clean(p.Name)
		p.Exe = Clean(p.Exe)
		p.Parent = Clean(p.Parent)
		p.CMDLine = Clean(p.CMDLine)
		p.Uptime = Clean(p.Uptime)
		p.Signature = Clean(p.Signature)
		p.Signer = Clean(p.Signer)
		p.TeamID = Clean(p.TeamID)
		p.VerifyError = Clean(p.VerifyError)
		p.FlagReason = Clean(p.FlagReason)
	}

	for i := range rep.Core.Privacy.Grants {
		g := &rep.Core.Privacy.Grants[i]
		g.Service = Clean(g.Service)
		g.Label = Clean(g.Label)
		cleanStrings(g.Clients)
	}

	for i := range rep.Core.Clipboard.Running {
		c := &rep.Core.Clipboard.Running[i]
		c.Name = Clean(c.Name)
		c.Category = Clean(c.Category)
		c.Exe = Clean(c.Exe)
		c.Parent = Clean(c.Parent)
		c.Uptime = Clean(c.Uptime)
	}
	cleanStrings(rep.Core.Clipboard.Installed)
	for i := range rep.Core.Clipboard.HistoryFiles {
		h := &rep.Core.Clipboard.HistoryFiles[i]
		h.Tool = Clean(h.Tool)
		h.Path = Clean(h.Path)
		h.Mode = Clean(h.Mode)
		h.ModTime = Clean(h.ModTime)
	}
	for i := range rep.Core.Clipboard.Watchers {
		w := &rep.Core.Clipboard.Watchers[i]
		w.Process = Clean(w.Process)
		w.Exe = Clean(w.Exe)
		w.Parent = Clean(w.Parent)
		w.CMDLine = Clean(w.CMDLine)
		w.Uptime = Clean(w.Uptime)
		w.Reason = Clean(w.Reason)
	}

	for i := range rep.Core.Apps.Items {
		app := &rep.Core.Apps.Items[i]
		app.Name = Clean(app.Name)
		app.Path = Clean(app.Path)
		app.Signature = Clean(app.Signature)
		app.Signer = Clean(app.Signer)
		app.TeamID = Clean(app.TeamID)
		app.VerifyError = Clean(app.VerifyError)
	}

	rep.Core.Resources.LoadAvg = Clean(rep.Core.Resources.LoadAvg)
	for i := range rep.Core.Resources.Disks {
		rep.Core.Resources.Disks[i].Mount = Clean(rep.Core.Resources.Disks[i].Mount)
	}
	cleanResourceItems(rep.Core.Resources.TopCPU)
	cleanResourceItems(rep.Core.Resources.TopMemory)
	for i := range rep.Core.Resources.TopNetwork {
		t := &rep.Core.Resources.TopNetwork[i]
		t.Name = Clean(t.Name)
		t.Exe = Clean(t.Exe)
		t.Signature = Clean(t.Signature)
		t.Signer = Clean(t.Signer)
		t.FlagReason = Clean(t.FlagReason)
	}
	for i := range rep.Core.Resources.TopDiskIO {
		d := &rep.Core.Resources.TopDiskIO[i]
		d.Name = Clean(d.Name)
		d.Exe = Clean(d.Exe)
	}
	for i := range rep.Core.Resources.NetInterface {
		rep.Core.Resources.NetInterface[i].Name = Clean(rep.Core.Resources.NetInterface[i].Name)
	}

	cleanStrings(rep.Core.Integrity.HostsCustom)
	cleanStrings(rep.Core.Integrity.HostsHijackItems)
	cleanStrings(rep.Core.Integrity.ShellRCHits)
	cleanStrings(rep.Core.Integrity.Proxies)
	cleanStrings(rep.Core.Integrity.CustomRootCAs)
	for i := range rep.Core.Integrity.SystemExtensions {
		se := &rep.Core.Integrity.SystemExtensions[i]
		se.Category = Clean(se.Category)
		se.BundleID = Clean(se.BundleID)
		se.Name = Clean(se.Name)
		se.TeamID = Clean(se.TeamID)
		se.State = Clean(se.State)
	}
	cleanStrings(rep.Core.Integrity.Profiles)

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

func cleanStringMap(m map[string]string) {
	for k, v := range m {
		m[k] = Clean(v)
	}
}

func cleanResourceItems(items []model.ProcessResourceItem) {
	for i := range items {
		it := &items[i]
		it.Name = Clean(it.Name)
		it.Exe = Clean(it.Exe)
		it.Uptime = Clean(it.Uptime)
		it.Signature = Clean(it.Signature)
		it.Signer = Clean(it.Signer)
		it.FlagReason = Clean(it.FlagReason)
	}
}
