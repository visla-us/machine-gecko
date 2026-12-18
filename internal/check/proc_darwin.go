//go:build darwin

package check

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// psRowFull matches pid, ppid, uid, elapsed time, %cpu, cputime, rss (KB) and
// the full executable path. Passing each -o keyword separately keeps macOS ps
// from truncating comm to 16 columns.
var (
	psRowFull = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\d+(?:\.\d+)?)\s+(\S+)\s+(\d+)\s+(.+?)\s*$`)
	psRow     = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.+?)\s*$`)
)

var pidArgsRow = regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)

func loadProcesses() processLoadResult {
	out, errOut, err := runCmd("ps", "-ax", "-o", "pid=", "-o", "ppid=", "-o", "uid=", "-o", "etime=", "-o", "%cpu=", "-o", "cputime=", "-o", "rss=", "-o", "comm=")
	if err != nil && strings.TrimSpace(out) == "" {
		return processLoadResult{err: fmt.Errorf("ps: %s", cmdFailure(err, errOut))}
	}
	procs := parsePS(out)
	if len(procs) == 0 {
		return processLoadResult{err: fmt.Errorf("ps 输出为空或无法解析")}
	}
	result := processLoadResult{procs: procs}
	if err != nil {
		// Keep the partially captured list; say why it may be incomplete.
		result.notes = append(result.notes, "进程列表可能不完整: "+cmdFailure(err, errOut))
	}
	var resolveErr error
	result.procs, resolveErr = resolveRelativeExes(result.procs)
	if resolveErr != nil {
		result.notes = append(result.notes, "部分进程的可执行路径无法解析: "+firstLine(resolveErr.Error()))
	}
	if err := fillArgs(result.procs); err != nil {
		result.notes = append(result.notes, "进程命令行采集不完整: "+firstLine(err.Error()))
	}
	return result
}

func parsePS(out string) []Proc {
	var procs []Proc
	for _, line := range strings.Split(out, "\n") {
		if m := psRowFull.FindStringSubmatch(line); m != nil {
			pid, _ := strconv.Atoi(m[1])
			ppid, _ := strconv.Atoi(m[2])
			uid, _ := strconv.Atoi(m[3])
			cpuPct, _ := strconv.ParseFloat(m[5], 64)
			rssKB, _ := strconv.ParseInt(m[7], 10, 64)
			procs = append(procs, Proc{
				PID: pid, PPID: ppid, UID: uid,
				ElapsedSec: parseEtime(m[4]),
				CPUPct:     cpuPct,
				CPUTimeSec: parseCPUTime(m[6]),
				RSSKB:      rssKB,
				Exe:        strings.TrimSpace(m[8]),
			})
			continue
		}
		if m := psRow.FindStringSubmatch(line); m != nil {
			pid, _ := strconv.Atoi(m[1])
			ppid, _ := strconv.Atoi(m[2])
			uid, _ := strconv.Atoi(m[3])
			procs = append(procs, Proc{
				PID: pid, PPID: ppid, UID: uid,
				ElapsedSec: parseEtime(m[4]),
				Exe:        strings.TrimSpace(m[5]),
			})
		}
	}
	return procs
}

// parseCPUTime parses macOS ps cputime values such as "442:52.71", "1:02:03"
// or "2-03:04:05" into whole seconds.
func parseCPUTime(s string) int64 {
	if i := strings.Index(s, "."); i >= 0 {
		s = s[:i]
	}
	return parseEtime(s)
}

// parseEtime parses ps etime values such as "30-19:10:10", "02:11:33",
// "13:22" or "05" into seconds.
func parseEtime(s string) int64 {
	var days int64
	if i := strings.Index(s, "-"); i >= 0 {
		days, _ = strconv.ParseInt(s[:i], 10, 64)
		s = s[i+1:]
	}
	parts := strings.Split(s, ":")
	var h, m, sec int64
	switch len(parts) {
	case 3:
		h, _ = strconv.ParseInt(parts[0], 10, 64)
		m, _ = strconv.ParseInt(parts[1], 10, 64)
		sec, _ = strconv.ParseInt(parts[2], 10, 64)
	case 2:
		m, _ = strconv.ParseInt(parts[0], 10, 64)
		sec, _ = strconv.ParseInt(parts[1], 10, 64)
	case 1:
		sec, _ = strconv.ParseInt(parts[0], 10, 64)
	}
	return days*86400 + h*3600 + m*60 + sec
}

// fillArgs reads full command lines for all processes in one ps call.
func fillArgs(procs []Proc) error {
	out, errOut, err := runCmd("ps", "-ax", "-o", "pid=", "-o", "args=")
	if err != nil {
		msg := firstLine(errOut)
		if msg == "" {
			msg = firstLine(err.Error())
		}
		return fmt.Errorf("ps args: %s", msg)
	}
	if out == "" {
		return fmt.Errorf("ps args 返回空输出")
	}
	args := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		m := pidArgsRow.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		args[pid] = strings.TrimSpace(m[2])
	}
	for i := range procs {
		if a, ok := args[procs[i].PID]; ok {
			procs[i].Args = a
		}
	}
	return nil
}

// resolveRelativeExes fills in full executable paths for processes whose
// argv[0] is a bare name (e.g. "node" or daemons started via PATH). One lsof
// call resolves every such pid; the first txt mapping per pid is the binary.
func resolveRelativeExes(procs []Proc) ([]Proc, error) {
	var pids []string
	for _, p := range procs {
		if p.Exe != "" && !filepath.IsAbs(p.Exe) {
			pids = append(pids, strconv.Itoa(p.PID))
		}
	}
	if len(pids) == 0 {
		return procs, nil
	}
	out, _, err := runCmd("lsof", "-a", "-d", "txt", "-Fn", "-p", strings.Join(pids, ","))
	if err != nil && out == "" {
		return procs, err
	}
	exe := map[int]string{}
	cur := 0
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "p"):
			cur, _ = strconv.Atoi(line[1:])
		case strings.HasPrefix(line, "n"):
			if cur != 0 {
				if _, ok := exe[cur]; !ok {
					exe[cur] = line[1:]
				}
			}
		}
	}
	for i := range procs {
		if e, ok := exe[procs[i].PID]; ok {
			procs[i].Exe = e
		}
	}
	// lsof may return status 1 for inaccessible system processes while still
	// returning useful records for the invoking user's processes. Treat an
	// empty result as failure, but do not turn normal partial permissions into
	// a noisy coverage warning.
	return procs, nil
}

// processArgs returns the command line captured by fillArgs.
func processArgs(p Proc) string { return p.Args }

// processCwdMap resolves current working directories for the given pids with
// one lsof call.
func processCwdMap(pids []int) map[int]string {
	out := map[int]string{}
	if len(pids) == 0 {
		return out
	}
	var parts []string
	for _, pid := range pids {
		parts = append(parts, strconv.Itoa(pid))
	}
	raw, _, err := runCmd("lsof", "-a", "-d", "cwd", "-Fn", "-p", strings.Join(parts, ","))
	if err != nil && raw == "" {
		return out
	}
	cur := 0
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "p"):
			cur, _ = strconv.Atoi(line[1:])
		case strings.HasPrefix(line, "n"):
			if cur != 0 {
				if _, ok := out[cur]; !ok {
					out[cur] = line[1:]
				}
			}
		}
	}
	return out
}

func osVersion() string {
	out, _, err := runCmd("sw_vers", "-productVersion")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}
