//go:build linux

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func loadProcesses() processLoadResult {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return processLoadResult{err: fmt.Errorf("读取 /proc: %w", err)}
	}
	var uptime float64
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			uptime, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	var procs []Proc
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		p := Proc{PID: pid}
		if exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe")); err == nil {
			p.Exe = exe
		}
		if data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat")); err == nil {
			if i := strings.LastIndex(string(data), ")"); i >= 0 {
				fields := strings.Fields(string(data)[i+1:])
				if len(fields) > 1 {
					p.PPID, _ = strconv.Atoi(fields[1])
				}
				if len(fields) > 12 {
					utime, _ := strconv.ParseInt(fields[11], 10, 64)
					stime, _ := strconv.ParseInt(fields[12], 10, 64)
					if total := (utime + stime) / 100; total > 0 {
						p.CPUTimeSec = total
					}
				}
				if len(fields) > 19 && uptime > 0 {
					if ticks, err := strconv.ParseInt(fields[19], 10, 64); err == nil {
						sec := int64(uptime) - ticks/100
						if sec > 0 {
							p.ElapsedSec = sec
						}
					}
				}
			}
		}
		if data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				switch {
				case strings.HasPrefix(line, "Uid:"):
					fields := strings.Fields(line)
					if len(fields) > 1 {
						p.UID, _ = strconv.Atoi(fields[1])
					}
				case strings.HasPrefix(line, "VmRSS:"):
					fields := strings.Fields(line)
					if len(fields) > 1 {
						p.RSSKB, _ = strconv.ParseInt(fields[1], 10, 64)
					}
				}
			}
		}
		if data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline")); err == nil && len(data) > 0 {
			p.Args = strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
		}
		if p.Exe != "" || p.Args != "" {
			procs = append(procs, p)
		}
	}
	if len(procs) == 0 {
		return processLoadResult{err: fmt.Errorf("/proc 中没有可读取的进程")}
	}
	return processLoadResult{procs: procs}
}

// processArgs returns the command line already read from /proc.
func processArgs(p Proc) string { return p.Args }

// processCwdMap resolves working directories from /proc.
func processCwdMap(pids []int) map[int]string {
	out := map[int]string{}
	for _, pid := range pids {
		if cwd, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "cwd")); err == nil {
			out[pid] = cwd
		}
	}
	return out
}

func osVersion() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return ""
}
