package check

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"gecko/internal/model"
)

const topResourceLimit = 30

func round1(v float64) float64 { return math.Round(v*10) / 10 }

func collectDisks(home string) []model.DiskUsage {
	mounts := []string{"/"}
	if home != "" {
		mounts = append(mounts, home)
	}
	var out []model.DiskUsage
	seenKey := map[string]bool{}
	for _, m := range mounts {
		var st syscall.Statfs_t
		if err := syscall.Statfs(m, &st); err != nil || st.Blocks == 0 {
			continue
		}
		bsize := uint64(st.Bsize)
		total := float64(st.Blocks) * float64(bsize)
		avail := float64(st.Bavail) * float64(bsize)
		used := total - avail
		if used < 0 {
			used = 0
		}
		// Deduplicate mounts sharing the exact same filesystem capacity (e.g. / and $HOME).
		key := fmt.Sprintf("%d:%d", st.Blocks, st.Bsize)
		if seenKey[key] {
			continue
		}
		seenKey[key] = true
		const gb = 1024 * 1024 * 1024
		out = append(out, model.DiskUsage{
			Mount:   m,
			TotalGB: round1(total / gb),
			UsedGB:  round1(used / gb),
			UsedPct: round1((used / total) * 100),
		})
	}
	return out
}

func runResources(r *runner) checkRun {
	res := checkRun{findings: []model.Finding{}}
	addProcessCoverageNotes(r, &res)

	r.core.Resources.LoadAvg = platformLoadAvg()
	disks := collectDisks(r.home)
	r.core.Resources.Disks = disks
	for _, d := range disks {
		if d.UsedPct >= 95 {
			res.findings = append(res.findings, finding(
				"resources", "resources.disk_nearly_full", model.SeverityReview,
				fmt.Sprintf("磁盘空间接近耗尽：%s (已用 %.1f%%)", d.Mount, d.UsedPct),
				"磁盘剩余空间极少，可能是日志异常暴涨、大文件落盘或缓存失控；请核查大文件来源。",
				map[string]any{"mount": d.Mount, "used_pct": d.UsedPct, "used_gb": d.UsedGB, "total_gb": d.TotalGB},
			))
		}
	}

	// Reuse already-verified process signatures from the processes check so
	// running a full scan does not invoke codesign twice on the same binaries.
	sigByExe := map[string]struct{ status, signer string }{}
	for _, p := range r.core.Processes.Items {
		if p.Exe != "" && p.Signature != "" {
			sigByExe[p.Exe] = struct{ status, signer string }{p.Signature, p.Signer}
		}
	}

	if r.procErr == nil && len(r.procs) > 0 {
		topCPU, topMem := aggregateProcessResources(r.procs, r.host.OS, sigByExe)
		r.core.Resources.TopCPU = topCPU
		r.core.Resources.TopMemory = topMem
		for i := range r.core.Resources.TopCPU {
			it := &r.core.Resources.TopCPU[i]
			if !it.Flagged {
				continue
			}
			res.findings = append(res.findings, finding(
				"resources", "resources.sustained_high_cpu", model.SeverityReview,
				fmt.Sprintf("非系统未签名/自签名程序持续高 CPU：%s (平均 %.1f%% / 瞬时 %.1f%%)", it.Name, it.AvgCPUPct, it.CPUPct),
				"该程序不在系统目录且无官方开发者签名，运行时间较长并持续占用较高 CPU（常见于本地重计算任务或挖矿程序）；请确认是否为你预期运行的程序。",
				map[string]any{
					"exe":          it.Exe,
					"pids":         it.PIDs,
					"cpu_pct":      it.CPUPct,
					"avg_cpu_pct":  it.AvgCPUPct,
					"cpu_time_sec": it.CPUTimeSec,
					"uptime":       it.Uptime,
					"signature":    it.Signature,
				},
			))
		}
	}

	collectPlatformTrafficAndIO(r, &res, sigByExe)
	r.stats["resources_top_cpu"] = len(r.core.Resources.TopCPU)
	r.stats["resources_top_memory"] = len(r.core.Resources.TopMemory)
	r.stats["resources_top_network"] = len(r.core.Resources.TopNetwork)
	r.stats["resources_top_disk_io"] = len(r.core.Resources.TopDiskIO)
	return res
}

// aggregateProcessResources groups running processes by executable (or name
// when exe is empty) and returns Top-30 lists by CPU and by resident memory.
func aggregateProcessResources(procs []Proc, osName string, sigByExe map[string]struct{ status, signer string }) (topCPU, topMem []model.ProcessResourceItem) {
	type agg struct {
		name       string
		exe        string
		count      int
		pids       []int
		cpuPct     float64
		cpuTimeSec int64
		rssKB      int64
		maxElapsed int64
	}
	groups := map[string]*agg{}
	for _, p := range procs {
		key := strings.TrimSpace(p.Exe)
		if key == "" {
			continue
		}
		g := groups[key]
		if g == nil {
			g = &agg{name: filepath.Base(key), exe: key}
			groups[key] = g
		}
		g.count++
		g.pids = append(g.pids, p.PID)
		g.cpuPct += p.CPUPct
		g.cpuTimeSec += p.CPUTimeSec
		g.rssKB += p.RSSKB
		if p.ElapsedSec > g.maxElapsed {
			g.maxElapsed = p.ElapsedSec
		}
	}

	buildItem := func(g *agg) model.ProcessResourceItem {
		sort.Ints(g.pids)
		pids := g.pids
		if len(pids) > 5 {
			pids = pids[:5]
		}
		avgCPU := 0.0
		if g.maxElapsed > 0 && g.cpuTimeSec > 0 {
			avgCPU = round1(float64(g.cpuTimeSec) / float64(g.maxElapsed) * 100)
		}
		it := model.ProcessResourceItem{
			Name:       g.name,
			Exe:        g.exe,
			Count:      g.count,
			PIDs:       pids,
			CPUPct:     round1(g.cpuPct),
			CPUTimeSec: g.cpuTimeSec,
			AvgCPUPct:  avgCPU,
			RSSMB:      round1(float64(g.rssKB) / 1024.0),
			Uptime:     formatElapsed(g.maxElapsed),
		}
		if s, ok := sigByExe[g.exe]; ok {
			it.Signature = s.status
			it.Signer = s.signer
		}
		// Conservative sustained high-CPU signal: non-system binary without an
		// official vendor signature running >= 10 minutes with sustained load.
		nonVendor := it.Signature == "unsigned" || it.Signature == "adhoc" || it.Signature == "invalid" || (osName != "macos" && it.Signature == "")
		if !isSystemProcessPath(g.exe, osName) && nonVendor && g.maxElapsed >= 600 && (avgCPU >= 50 || g.cpuPct >= 80) {
			it.Flagged = true
			it.FlagReason = fmt.Sprintf("持续高 CPU (平均 %.1f%% / 瞬时 %.1f%%)", avgCPU, round1(g.cpuPct))
		}
		return it
	}

	all := make([]*agg, 0, len(groups))
	for _, g := range groups {
		all = append(all, g)
	}

	// Top CPU: prioritize cumulative CPU time, breaking ties by instantaneous %CPU.
	cpuList := make([]*agg, 0, len(all))
	for _, g := range all {
		if g.cpuTimeSec > 0 || g.cpuPct >= 0.1 {
			cpuList = append(cpuList, g)
		}
	}
	sort.Slice(cpuList, func(i, j int) bool {
		if cpuList[i].cpuTimeSec != cpuList[j].cpuTimeSec {
			return cpuList[i].cpuTimeSec > cpuList[j].cpuTimeSec
		}
		if cpuList[i].cpuPct != cpuList[j].cpuPct {
			return cpuList[i].cpuPct > cpuList[j].cpuPct
		}
		return cpuList[i].exe < cpuList[j].exe
	})
	if len(cpuList) > topResourceLimit {
		cpuList = cpuList[:topResourceLimit]
	}
	for _, g := range cpuList {
		topCPU = append(topCPU, buildItem(g))
	}

	// Top Memory: sort by resident memory (RSS).
	memList := make([]*agg, 0, len(all))
	for _, g := range all {
		if g.rssKB >= 1024 { // >= 1 MB
			memList = append(memList, g)
		}
	}
	sort.Slice(memList, func(i, j int) bool {
		if memList[i].rssKB != memList[j].rssKB {
			return memList[i].rssKB > memList[j].rssKB
		}
		return memList[i].exe < memList[j].exe
	})
	if len(memList) > topResourceLimit {
		memList = memList[:topResourceLimit]
	}
	for _, g := range memList {
		topMem = append(topMem, buildItem(g))
	}
	return topCPU, topMem
}

type nettopRow struct {
	Name     string
	PID      int
	BytesIn  uint64
	BytesOut uint64
}

// parseNettop parses `nettop -P -L 1 -n -J bytes_in,bytes_out` CSV lines such as:
//
//	mDNSResponder.237,530598962,20775985,
func parseNettop(out string) []nettopRow {
	var rows []nettopRow
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, ",") {
			continue
		}
		cols := strings.Split(s, ",")
		if len(cols) < 3 {
			continue
		}
		procCol := strings.TrimSpace(cols[0])
		dot := strings.LastIndex(procCol, ".")
		if dot <= 0 {
			continue
		}
		pid, err := strconv.Atoi(procCol[dot+1:])
		if err != nil {
			continue
		}
		inB, err1 := strconv.ParseUint(strings.TrimSpace(cols[1]), 10, 64)
		outB, err2 := strconv.ParseUint(strings.TrimSpace(cols[2]), 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if inB == 0 && outB == 0 {
			continue
		}
		rows = append(rows, nettopRow{
			Name:     procCol[:dot],
			PID:      pid,
			BytesIn:  inB,
			BytesOut: outB,
		})
	}
	return rows
}

// parseProcNetDev parses Linux `/proc/net/dev` cumulative interface traffic,
// skipping the loopback interface.
func parseProcNetDev(out string) []model.NetInterfaceTraffic {
	var items []model.NetInterfaceTraffic
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil || (rx == 0 && tx == 0) {
			continue
		}
		items = append(items, model.NetInterfaceTraffic{
			Name:     iface,
			BytesIn:  rx,
			BytesOut: tx,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].BytesIn+items[i].BytesOut > items[j].BytesIn+items[j].BytesOut
	})
	return items
}
