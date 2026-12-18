//go:build linux

package check

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"gecko/internal/execx"
)

func platformListeners() ([]listener, string) {
	if !execx.Available("ss") {
		return nil, "ss (iproute2) 不可用，无法枚举监听端口"
	}
	out, errOut, err := execx.Run(5*time.Second, "ss", "-H", "-ltnp")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, "ss 执行失败: " + firstLine(errOut)
	}
	return parseSSListeners(out), ""
}

var (
	ssCmd = regexp.MustCompile(`\("([^"]+)"`)
	ssPid = regexp.MustCompile(`pid=(\d+)`)
)

// parseSSListeners parses `ss -H -ltnp` lines such as:
//
//	LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=123,fd=3))
func parseSSListeners(out string) []listener {
	var listeners []listener
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "LISTEN" {
			continue
		}
		host, port, ok := splitListenAddr(fields[3])
		if !ok {
			continue
		}
		l := listener{Addr: fields[3], Host: host, Port: port}
		rest := strings.Join(fields[4:], " ")
		if m := ssCmd.FindStringSubmatch(rest); m != nil {
			l.Command = m[1]
		}
		if m := ssPid.FindStringSubmatch(rest); m != nil {
			l.PID, _ = strconv.Atoi(m[1])
		}
		listeners = append(listeners, l)
	}
	return listeners
}
