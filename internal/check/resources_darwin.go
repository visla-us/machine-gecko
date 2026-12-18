//go:build darwin

package check

import (
	"path/filepath"
	"sort"
	"strings"

	"gecko/internal/execx"
	"gecko/internal/model"
)

func platformLoadAvg() string {
	if out, ok := cmdText("sysctl", "-n", "vm.loadavg"); ok {
		s := strings.TrimSpace(strings.Trim(out, "{}"))
		if fields := strings.Fields(s); len(fields) >= 3 {
			return strings.Join(fields[:3], " ")
		}
	}
	return ""
}

func collectPlatformTrafficAndIO(r *runner, res *checkRun, sigByExe map[string]struct{ status, signer string }) {
	if !execx.Available("nettop") {
		appendNote(&res.note, "nettop 不可用，未采集进程网络流量")
		return
	}
	out, errOut, err := runCmd("nettop", "-P", "-L", "1", "-n", "-J", "bytes_in,bytes_out")
	if err != nil && strings.TrimSpace(out) == "" {
		appendNote(&res.note, "进程网络流量未采集: "+cmdFailure(err, errOut))
		return
	}
	rows := parseNettop(out)
	if len(rows) == 0 {
		return
	}

	type agg struct {
		name     string
		exe      string
		count    int
		pids     []int
		bytesIn  uint64
		bytesOut uint64
	}
	groups := map[string]*agg{}
	for _, row := range rows {
		proc := r.procByPID[row.PID]
		exe := proc.Exe
		if exe == "" {
			exe = r.procExe[row.PID]
		}
		key := exe
		name := row.Name
		if key != "" {
			name = filepath.Base(key)
		} else {
			key = "name:" + row.Name
		}
		g := groups[key]
		if g == nil {
			g = &agg{name: name, exe: exe}
			groups[key] = g
		}
		g.count++
		g.pids = append(g.pids, row.PID)
		g.bytesIn += row.BytesIn
		g.bytesOut += row.BytesOut
	}

	list := make([]*agg, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool {
		ti, tj := list[i].bytesIn+list[i].bytesOut, list[j].bytesIn+list[j].bytesOut
		if ti != tj {
			return ti > tj
		}
		return list[i].name < list[j].name
	})
	if len(list) > topResourceLimit {
		list = list[:topResourceLimit]
	}

	items := make([]model.ProcessTrafficItem, 0, len(list))
	for _, g := range list {
		sort.Ints(g.pids)
		pids := g.pids
		if len(pids) > 5 {
			pids = pids[:5]
		}
		it := model.ProcessTrafficItem{
			Name:     g.name,
			Exe:      g.exe,
			Count:    g.count,
			PIDs:     pids,
			BytesIn:  g.bytesIn,
			BytesOut: g.bytesOut,
		}
		if s, ok := sigByExe[g.exe]; ok {
			it.Signature = s.status
			it.Signer = s.signer
		}
		items = append(items, it)
	}
	r.core.Resources.TopNetwork = items
}
