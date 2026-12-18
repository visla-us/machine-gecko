package redact

import (
	"strings"
	"testing"

	"gecko/internal/model"
)

func TestSanitizeReportCoversCoreHostPostureAndChecks(t *testing.T) {
	rep := model.Report{
		Host: model.Host{Hostname: "host.example", User: "alice"},
		Core: model.Core{Listeners: model.CoreListeners{Items: []model.CoreListenerItem{{
			Addr:    "*:8080",
			CMDLine: "server --token=core-secret-value",
			Cwd:     "/tmp/work",
		}}}},
		Checks:  []model.Check{{Note: "tool --password=check-secret-value"}},
		Posture: []model.PostureItem{{Detail: "password=posture-secret-value"}},
		Findings: []model.Finding{{
			Title:    "server --token=finding-secret-value",
			Evidence: map[string]any{"cmdline": "server --api_key evidence-secret-value"},
		}},
	}

	SanitizeReport(&rep)
	all := []string{
		rep.Core.Listeners.Items[0].CMDLine,
		rep.Checks[0].Note,
		rep.Posture[0].Detail,
		rep.Findings[0].Title,
		rep.Findings[0].Evidence["cmdline"].(string),
	}
	for _, value := range all {
		for _, secret := range []string{"core-secret-value", "check-secret-value", "posture-secret-value", "finding-secret-value", "evidence-secret-value"} {
			if strings.Contains(value, secret) {
				t.Fatalf("secret %q leaked in %q", secret, value)
			}
		}
	}
	if rep.Host.Hostname != "host.example" || rep.Core.Listeners.Items[0].Cwd != "/tmp/work" {
		t.Fatalf("ordinary values changed: %+v", rep)
	}
}
