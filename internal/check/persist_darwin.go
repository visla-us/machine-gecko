//go:build darwin

package check

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

// runPersistence inspects launchd plists, records every valid entry into the
// factual inventory (with light signature metadata) and flags entries matching
// offline rules.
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
	sigCache := map[string]signInfo{}

	cachedSig := func(prog string) signInfo {
		if prog == "" || !filepath.IsAbs(prog) {
			return signInfo{}
		}
		if s, ok := sigCache[prog]; ok {
			return s
		}
		s := signerOf(prog)
		sigCache[prog] = s
		return s
	}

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
			if scanned >= 300 {
				break
			}
			path := filepath.Join(d.path, e.Name())
			raw, _, err := runCmd("plutil", "-convert", "json", "-o", "-", path)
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
			label := pl.Label
			if label == "" {
				label = strings.TrimSuffix(e.Name(), ".plist")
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

			sig := cachedSig(program)
			scriptPath := resolveTargetScript(program, args, r.home)
			scriptHits, scriptHigh := inspectScriptFile(scriptPath)
			if scriptHigh != "" && sev != model.SeverityHigh {
				sev = model.SeverityHigh
				reason = scriptHigh
			}
			if sig.Status == "invalid" && sev != model.SeverityHigh {
				sev = model.SeverityHigh
				reason = "可执行文件代码签名校验失败 (invalid)"
			}
			item := model.PersistenceItem{
				Kind:        "launchd",
				Name:        label,
				Scope:       d.scope,
				Path:        path,
				Program:     program,
				Args:        strings.Join(args, " "),
				RunAtLoad:   pl.RunAtLoad,
				Disabled:    pl.Disabled,
				Signature:   sig.Status,
				Signer:      sig.Authority,
				TeamID:      sig.TeamID,
				VerifyError: sig.VerifyError,
				ScriptHits:  scriptHits,
				Flagged:     sev != "",
				FlagReason:  reason,
			}
			if pl.StartInterval > 0 {
				item.Schedule = fmt.Sprintf("every %ds", pl.StartInterval)
			}
			r.addPersistenceItem(item)

			if sev == "" || len(res.findings) >= maxFindings {
				continue
			}
			ev := map[string]any{
				"plist":       path,
				"scope":       d.scope,
				"label":       label,
				"program":     program,
				"run_at_load": pl.RunAtLoad,
				"reason":      reason,
				"signature":   sig.Status,
			}
			if sig.Authority != "" {
				ev["signer"] = sig.Authority
			}
			if sig.TeamID != "" {
				ev["team_id"] = sig.TeamID
			}
			if sig.VerifyError != "" {
				ev["verify_error"] = sig.VerifyError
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
			if len(scriptHits) > 0 {
				ev["script"] = scriptPath
				ev["script_hits"] = scriptHits
			}
			kind := "persistence.suspicious_launch_item"
			title := "可疑启动项：" + label
			if sig.Status == "invalid" {
				kind = "persistence.invalid_signature"
				title = "启动项代码签名无效：" + label
			} else if scriptHigh != "" {
				kind = "persistence.suspicious_script_content"
			}

			res.findings = append(res.findings, finding(
				"persistence", kind, sev,
				title,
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

// userCrontabFiles lists per-user crontab files. Only root can read them.
func userCrontabFiles() []string {
	return globFiles("/usr/lib/cron/tabs/*")
}
