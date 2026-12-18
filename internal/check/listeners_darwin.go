//go:build darwin

package check

import (
	"strings"

	"gecko/internal/execx"
)

func platformListeners() ([]listener, string) {
	if !execx.Available("lsof") {
		return nil, "lsof 不可用，无法枚举监听端口"
	}
	out, errOut, err := runCmd("lsof", "-nP", "-w", "-iTCP", "-sTCP:LISTEN", "-FpcnT")
	if err != nil && strings.TrimSpace(out) == "" {
		// No output at all: this check has nothing to report on, so say so
		// instead of looking like a machine without listeners.
		return nil, "无法枚举监听端口: " + cmdFailure(err, errOut)
	}
	// A partially captured list is still evidence; the caller's timeout note
	// explains why it may be incomplete.
	return parseLsofListeners(out), ""
}

func platformOutbound() ([]outboundConn, string) {
	if !execx.Available("lsof") {
		return nil, "lsof 不可用，无法枚举对外连接"
	}
	out, errOut, err := runCmd("lsof", "-nP", "-w", "-iTCP", "-sTCP:ESTABLISHED", "-Fpcn")
	if err != nil && strings.TrimSpace(out) == "" {
		// lsof returns exit status 1 when no established TCP sockets exist; an
		// empty stderr means zero matches rather than an execution failure.
		if strings.TrimSpace(errOut) == "" && !isTimeout(err) {
			return nil, ""
		}
		return nil, "无法枚举对外连接: " + cmdFailure(err, errOut)
	}
	return parseLsofOutbound(out), ""
}
