//go:build darwin

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gecko/internal/model"
)

type tccService struct {
	id     string
	slug   string
	label  string
	detail string
}

var tccServices = []tccService{
	{"kTCCServiceAccessibility", "accessibility", "辅助功能", "这些客户端可以控制其他应用、读取屏幕内容或模拟输入。"},
	{"kTCCServiceScreenCapture", "screen_capture", "屏幕录制", "这些客户端可以截取屏幕内容和系统音频。"},
	{"kTCCServiceListenEvent", "input_monitoring", "输入监控", "这些客户端可以监听键盘和鼠标事件，具备键盘记录能力。"},
	{"kTCCServicePostEvent", "post_event", "发送输入事件", "这些客户端可以向其他应用注入键盘、鼠标事件。"},
	{"kTCCServiceSystemPolicyAllFiles", "full_disk_access", "完全磁盘访问", "这些客户端可以读取受保护的目录（邮件、浏览器数据、其他应用数据）。"},
	{"kTCCServiceMicrophone", "microphone", "麦克风", "这些客户端可以使用麦克风。"},
	{"kTCCServiceCamera", "camera", "摄像头", "这些客户端可以使用摄像头。"},
}

// parseTCC parses `sqlite3` rows of service|client|auth_value.
func parseTCC(out string) map[string][]string {
	grants := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 3 {
			continue
		}
		svc, client := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if svc == "" || client == "" {
			continue
		}
		grants[svc] = append(grants[svc], client)
	}
	return grants
}

// runPrivacy reports apps that hold sensitive TCC grants. Reading the user's
// TCC database needs Full Disk Access; without it the check is reported as
// skipped instead of empty.
func runPrivacy(r *runner) checkRun {
	db := filepath.Join(r.home, "Library", "Application Support", "com.apple.TCC", "TCC.db")
	if _, err := os.Stat(db); err != nil {
		return skipped("TCC 数据库不存在，无法检查隐私授权: " + firstLine(err.Error()))
	}
	out, errOut, err := runCmd("sqlite3", "-readonly", db,
		"SELECT service, client, auth_value FROM access WHERE auth_value = 2 ORDER BY service, client;")
	if err != nil {
		msg := firstLine(errOut)
		if msg == "" {
			msg = firstLine(err.Error())
		}
		return skipped("无法读取 TCC 权限库（需要给运行 gecko 的终端或应用授予「完全磁盘访问权限」）: " + msg)
	}

	grants := parseTCC(out)
	r.core.Privacy.Checked = true
	res := checkRun{findings: []model.Finding{}}
	for _, svc := range tccServices {
		clients := grants[svc.id]
		if len(clients) == 0 {
			continue
		}
		sort.Strings(clients)
		total := len(clients)
		if len(clients) > 40 {
			clients = append(clients[:40], "…")
		}
		r.core.Privacy.Grants = append(r.core.Privacy.Grants, model.PrivacyGrant{
			Service: svc.id,
			Label:   svc.label,
			Count:   total,
			Clients: append([]string(nil), clients...),
		})
		res.findings = append(res.findings, finding(
			"privacy_grants", "privacy_grants."+svc.slug, model.SeverityInfo,
			fmt.Sprintf("%s授权：%d 个客户端", svc.label, total),
			svc.detail+"授权可能是你或某个工具主动给予的；如果不是你预期的应用，请在「系统设置 → 隐私与安全性」中检查。",
			map[string]any{
				"service": svc.id,
				"clients": clients,
			},
		))
	}
	r.stats["privacy_grants_reported"] = len(res.findings)
	return res
}
