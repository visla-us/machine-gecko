//go:build linux

package check

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gecko/internal/model"
)

func platformLoadAvg() string {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		return strings.Join(fields[:3], " ")
	}
	return ""
}

func collectPlatformTrafficAndIO(r *runner, res *checkRun, _ map[string]struct{ status, signer string }) {
	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		r.core.Resources.NetInterface = parseProcNetDev(string(data))
	}

	type agg struct {
		name       string
		exe        string
		count      int
		pids       []int
		readBytes  uint64
		writeBytes uint64
	}
	groups := map[string]*agg{}
	unreadable := 0
	for _, p := range r.procs {
		if p.Exe == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(p.PID), "io"))
		if err != nil {
			if os.IsPermission(err) {
				unreadable++
			}
			continue
		}
		var rb, wb uint64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			switch fields[0] {
			case "read_bytes:":
				rb, _ = strconv.ParseUint(fields[1], 10, 64)
			case "write_bytes:":
				wb, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
		if rb == 0 && wb == 0 {
			continue
		}
		g := groups[p.Exe]
		if g == nil {
			g = &agg{name: filepath.Base(p.Exe), exe: p.Exe}
			groups[p.Exe] = g
		}
		g.count++
		g.pids = append(g.pids, p.PID)
		g.readBytes += rb
		g.writeBytes += wb
	}
	if unreadable > 0 && !r.isRoot {
		appendNote(&res.note, "部分其他用户进程的 /proc/*/io 需要 root 权限读取")
	}

	list := make([]*agg, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool {
		ti, tj := list[i].readBytes+list[i].writeBytes, list[j].readBytes+list[j].writeBytes
		if ti != tj {
			return ti > tj
		}
		return list[i].exe < list[j].exe
	})
	if len(list) > topResourceLimit {
		list = list[:topResourceLimit]
	}

	items := make([]model.ProcessDiskIOItem, 0, len(list))
	for _, g := range list {
		sort.Ints(g.pids)
		pids := g.pids
		if len(pids) > 5 {
			pids = pids[:5]
		}
		items = append(items, model.ProcessDiskIOItem{
			Name:       g.name,
			Exe:        g.exe,
			Count:      g.count,
			PIDs:       pids,
			ReadBytes:  g.readBytes,
			WriteBytes: g.writeBytes,
		})
	}
	r.core.Resources.TopDiskIO = items
}
