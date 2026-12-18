//go:build darwin

package check

import (
	"strings"
	"time"

	"gecko/internal/execx"
)

func platformListeners() ([]listener, string) {
	if !execx.Available("lsof") {
		return nil, "lsof 不可用，无法枚举监听端口"
	}
	out, errOut, err := execx.Run(8*time.Second, "lsof", "-nP", "-w", "-iTCP", "-sTCP:LISTEN", "-FpcnT")
	if out == "" && strings.TrimSpace(errOut) == "" {
		return nil, ""
	}
	if err != nil && out == "" {
		return nil, "lsof 执行失败: " + firstLine(errOut)
	}
	return parseLsofListeners(out), ""
}
