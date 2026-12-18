//go:build darwin

package check

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gecko/internal/execx"
	"gecko/internal/model"
)

type launchPlist struct {
	Label                string            `json:"Label"`
	Program              string            `json:"Program"`
	ProgramArguments     []string          `json:"ProgramArguments"`
	EnvironmentVariables map[string]string `json:"EnvironmentVariables"`
	RunAtLoad            bool              `json:"RunAtLoad"`
	Disabled             bool              `json:"Disabled"`
	StartInterval        int               `json:"StartInterval"`
}

type launchDir struct {
	path  string
	scope string
}

// runPersistence inspects launchd plists and flags entries that run from
// suspicious paths or through an interpreter.
func runPersistence(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	dirs := []launchDir{
		{filepath.Join(r.home, "Library", "LaunchAgents"), "user"},
		{"/Library/LaunchAgents", "system"},
		{"/Library/LaunchDaemons", "system"},
	}
	const maxFindings = 50
	scanned := 0
	dirFailures := 0
	itemFailures := 0

	for _, d := range dirs {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			if !os.IsNotExist(err) {
				dirFailures++
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".plist") {
				continue
			}
			if scanned >= 300 || len(res.findings) >= maxFindings {
				break
			}
			path := filepath.Join(d.path, e.Name())
			raw, _, err := execx.Run(2*time.Second, "plutil", "-convert", "json", "-o", "-", path)
			if err != nil {
				itemFailures++
				continue
			}
			var pl launchPlist
			if err := json.Unmarshal([]byte(raw), &pl); err != nil {
				itemFailures++
				continue
			}
			if pl.Label == "" && pl.Program == "" && len(pl.ProgramArguments) == 0 {
				continue
			}
			scanned++

			program := pl.Program
			args := pl.ProgramArguments
			if program == "" && len(args) > 0 {
				program = args[0]
				args = args[1:]
			}
			sev, reason := evaluateLaunch(program, args, r.home)
			envInject := ""
			for _, key := range []string{"DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "LD_PRELOAD"} {
				if v := strings.TrimSpace(pl.EnvironmentVariables[key]); v != "" {
					envInject = key + "=" + v
					sev = model.SeverityHigh
					reason = "启动项注入环境变量 " + key
					break
				}
			}
			if sev == "" {
				continue
			}
			label := pl.Label
			if label == "" {
				label = strings.TrimSuffix(e.Name(), ".plist")
			}
			ev := map[string]any{
				"plist":       path,
				"scope":       d.scope,
				"label":       label,
				"program":     program,
				"run_at_load": pl.RunAtLoad,
				"reason":      reason,
			}
			if len(args) > 0 {
				ev["args"] = strings.Join(args, " ")
			}
			if pl.StartInterval > 0 {
				ev["start_interval"] = pl.StartInterval
			}
			if pl.Disabled {
				ev["disabled"] = true
			}
			if envInject != "" {
				ev["env_injection"] = envInject
			}
			applySignature(ev, program)

			res.findings = append(res.findings, finding(
				"persistence", "persistence.suspicious_launch_item", sev,
				"可疑启动项："+label,
				"开机启动项 "+label+"（"+d.scope+"）启动 "+program+"；判定原因："+reason+"。",
				ev,
			))
		}
	}

	r.stats["launch_items_scanned"] = scanned
	r.stats["launch_items_failed"] = itemFailures
	if dirFailures > 0 {
		appendNote(&res.note, fmt.Sprintf("%d 个 LaunchAgents/LaunchDaemons 目录无法读取", dirFailures))
	}
	if itemFailures > 0 {
		appendNote(&res.note, fmt.Sprintf("%d 个 launchd plist 无法读取或解析", itemFailures))
	}
	r.stats["launch_items_flagged"] = len(res.findings)
	runCron(r, &res)
	runAuthorizedKeys(r, &res)
	runPeriodic(r, &res)
	runLoginHooks(r, &res)
	runBTM(r, &res)
	return res
}
