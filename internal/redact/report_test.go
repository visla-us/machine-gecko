package redact

import (
	"strings"
	"testing"

	"gecko/internal/model"
)

func TestSanitizeReportCoversCoreHostPostureAndChecks(t *testing.T) {
	rep := model.Report{
		Host: model.Host{Hostname: "host.example", User: "alice"},
		Core: model.Core{
			Accounts: model.CoreAccounts{
				SudoersRules:       []string{"alice ALL=(ALL) NOPASSWD: /bin/cmd --token=sudo-secret-value"},
				RemoteLoginSamples: []string{"alice ssh 1.2.3.4 password=login-secret-value"},
			},
			Remote: model.CoreRemote{
				SSHDConfig:       map[string]string{"banner": "Bearer sshd-secret-value"},
				SSHProxyCommands: []string{"Host jump: ProxyCommand ssh -W %h:%p --token=ssh-proxy-secret"},
			},
			Listeners: model.CoreListeners{Items: []model.CoreListenerItem{{
				Addr:    "*:8080",
				CMDLine: "server --token=core-secret-value",
				Cwd:     "/tmp/work",
			}}},
			Outbound: model.CoreOutbound{Items: []model.OutboundGroup{{
				Process: "curl",
				Remotes: []string{"https://user:out-secret-value@example.com"},
			}}},
			Persistence: model.CorePersistence{
				Items: []model.PersistenceItem{{
					Kind:       "launchd",
					Name:       "com.example.agent",
					Program:    "/usr/local/bin/agent",
					Args:       "--api-key=persist-secret-value",
					ScriptHits: []string{"curl -H 'Authorization: Bearer script-secret-value' https://example.com"},
				}},
				AuthorizedKeys: []model.AuthorizedKeyItem{{
					File:    "/Users/alice/.ssh/authorized_keys",
					KeyType: "ssh-ed25519",
					Comment: "token=key-secret-value",
				}},
			},
			Processes: model.CoreProcesses{
				Items: []model.ProcessSummary{{
					Name:    "worker",
					Exe:     "/usr/local/bin/worker",
					CMDLine: "worker --secret=proc-secret-value",
				}},
			},
			Privacy: model.CorePrivacy{
				Checked: true,
				Grants: []model.PrivacyGrant{{
					Service: "kTCCServiceAccessibility",
					Label:   "辅助功能",
					Clients: []string{"com.example.app --token=tcc-secret-value"},
				}},
			},
			Clipboard: model.CoreClipboard{
				Watchers: []model.ClipboardWatcher{{
					Process: "sh",
					CMDLine: "sh -c 'pbpaste | curl -H \"Authorization: Bearer clip-secret-value\" https://x'",
				}},
			},
			Integrity: model.CoreIntegrity{
				ShellRCHits:   []string{"export API_KEY=rc-secret-value"},
				Proxies:       []string{"http://alice:proxy-secret-value@proxy.corp:8080"},
				CustomRootCAs: []string{"CA --token=ca-secret-value"},
				Profiles:      []string{"profile --secret=profile-secret-value"},
			},
		},
		Checks:  []model.Check{{Note: "tool --password=check-secret-value"}},
		Posture: []model.PostureItem{{Detail: "password=posture-secret-value"}},
		Findings: []model.Finding{{
			Title:    "server --token=finding-secret-value",
			Evidence: map[string]any{"cmdline": "server --api_key evidence-secret-value"},
		}},
	}

	SanitizeReport(&rep)
	all := []string{
		rep.Core.Accounts.SudoersRules[0],
		rep.Core.Accounts.RemoteLoginSamples[0],
		rep.Core.Remote.SSHDConfig["banner"],
		rep.Core.Remote.SSHProxyCommands[0],
		rep.Core.Listeners.Items[0].CMDLine,
		rep.Core.Outbound.Items[0].Remotes[0],
		rep.Core.Persistence.Items[0].Args,
		rep.Core.Persistence.Items[0].ScriptHits[0],
		rep.Core.Persistence.AuthorizedKeys[0].Comment,
		rep.Core.Processes.Items[0].CMDLine,
		rep.Core.Privacy.Grants[0].Clients[0],
		rep.Core.Clipboard.Watchers[0].CMDLine,
		rep.Core.Integrity.ShellRCHits[0],
		rep.Core.Integrity.Proxies[0],
		rep.Core.Integrity.CustomRootCAs[0],
		rep.Core.Integrity.Profiles[0],
		rep.Checks[0].Note,
		rep.Posture[0].Detail,
		rep.Findings[0].Title,
		rep.Findings[0].Evidence["cmdline"].(string),
	}
	secrets := []string{
		"sudo-secret-value", "login-secret-value", "sshd-secret-value",
		"ssh-proxy-secret", "core-secret-value", "out-secret-value",
		"persist-secret-value", "script-secret-value", "key-secret-value",
		"proc-secret-value", "tcc-secret-value", "clip-secret-value", "rc-secret-value",
		"proxy-secret-value", "ca-secret-value", "profile-secret-value",
		"check-secret-value", "posture-secret-value", "finding-secret-value",
		"evidence-secret-value",
	}
	for _, value := range all {
		for _, secret := range secrets {
			if strings.Contains(value, secret) {
				t.Fatalf("secret %q leaked in %q", secret, value)
			}
		}
	}
	if rep.Host.Hostname != "host.example" || rep.Core.Listeners.Items[0].Cwd != "/tmp/work" {
		t.Fatalf("ordinary values changed: %+v", rep)
	}
}
