//go:build linux

package check

import (
	"regexp"
	"strconv"
	"strings"

	"gecko/internal/execx"
)

func platformListeners() ([]listener, string) {
	if !execx.Available("ss") {
		return nil, "ss (iproute2) 不可用，无法枚举监听端口"
	}
	out, errOut, err := runCmd("ss", "-H", "-ltnp")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, "无法枚举监听端口: " + cmdFailure(err, errOut)
	}
	// A partially captured list is still evidence; the caller's timeout note
	// explains why it may be incomplete.
	return parseSSListeners(out), ""
}

func platformOutbound() ([]outboundConn, string) {
	if !execx.Available("ss") {
		return nil, "ss (iproute2) 不可用，无法枚举对外连接"
	}
	out, errOut, err := runCmd("ss", "-H", "-tnp")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, "无法枚举对外连接: " + cmdFailure(err, errOut)
	}
	return parseSSOutbound(out), ""
}

// parseSSOutbound parses `ss -H -tnp` lines in ESTAB state such as:
//
//	ESTAB 0 0 192.0.2.10:51234 93.184.216.34:443 users:(("curl",pid=456,fd=5))
func parseSSOutbound(out string) []outboundConn {
	var conns []outboundConn
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "ESTAB" {
			continue
		}
		rHost, _, ok := splitListenAddr(fields[4])
		if !ok {
			continue
		}
		c := outboundConn{Local: fields[3], Remote: fields[4], RemoteHost: rHost}
		rest := strings.Join(fields[5:], " ")
		if m := ssCmd.FindStringSubmatch(rest); m != nil {
			c.Command = m[1]
		}
		if m := ssPid.FindStringSubmatch(rest); m != nil {
			c.PID, _ = strconv.Atoi(m[1])
		}
		conns = append(conns, c)
	}
	return conns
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
