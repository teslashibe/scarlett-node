package webruntime

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func processTable() ([]procInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, errors.New("process table unavailable")
	}
	var table []procInfo
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		if row, ok := parseStat(pid, raw); ok {
			table = append(table, row)
		}
	}
	return table, nil
}

func parseStat(pid int, raw []byte) (procInfo, bool) {

	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return procInfo{}, false
	}
	f := strings.Fields(string(raw[end+1:]))
	if len(f) < 3 {
		return procInfo{}, false
	}
	ppid, e1 := strconv.Atoi(f[1])
	pgid, e2 := strconv.Atoi(f[2])
	if e1 != nil || e2 != nil {
		return procInfo{}, false
	}
	return procInfo{PID: pid, PPID: ppid, PGID: pgid, Zombie: f[0] == "Z"}, true
}

func treeMemory(tree []procInfo) uint64 {
	var total uint64
	for _, p := range tree {
		total += pss(p.PID)
	}
	return total
}

func pss(pid int) uint64 {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/smaps_rollup")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Pss:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				return kb * 1024
			}
		}
	}
	return 0
}

func physicalMemory() (uint64, error) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0, err
	}
	host := uint64(info.Totalram) * uint64(info.Unit)
	return effectiveMemory(host, cgroupMemoryLimit("/")), nil
}

func effectiveMemory(host, limit uint64) uint64 {
	if limit > 0 && limit < host {
		return limit
	}
	return host
}

const cgroupUnlimited = 1 << 60

const cgroupDepth = 64

func cgroupMemoryLimit(root string) uint64 {
	own, _ := os.ReadFile(filepath.Join(root, "proc", "self", "cgroup"))
	v2, v1 := cgroupPaths(string(own))
	if limit, found := cgroupLimitUp(filepath.Join(root, "sys", "fs", "cgroup"), v2, "memory.max"); found {
		return limit
	}
	limit, _ := cgroupLimitUp(filepath.Join(root, "sys", "fs", "cgroup", "memory"), v1, "memory.limit_in_bytes")
	return limit
}

func cgroupPaths(raw string) (v2, v1 string) {
	v2, v1 = "/", "/"
	for _, line := range strings.Split(raw, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || !strings.HasPrefix(f[2], "/") {
			continue
		}
		switch {
		case f[0] == "0" && f[1] == "":
			v2 = f[2]
		case slices.Contains(strings.Split(f[1], ","), "memory"):
			v1 = f[2]
		}
	}
	return v2, v1
}

func cgroupLimitUp(base, rel, name string) (limit uint64, found bool) {

	rel = path.Clean("/" + rel)
	for depth := 0; depth < cgroupDepth; depth++ {
		if value, ok := readCgroupLimit(filepath.Join(base, filepath.FromSlash(rel), name)); ok {
			found = true
			if value > 0 && (limit == 0 || value < limit) {
				limit = value
			}
		}
		if rel == "/" {
			break
		}
		rel = path.Dir(rel)
	}
	return limit, found
}

func readCgroupLimit(file string) (value uint64, ok bool) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return 0, false
	}
	text := strings.TrimSpace(string(raw))
	if text == "max" {
		return 0, true
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false
	}
	if n >= cgroupUnlimited {
		return 0, true
	}
	return n, true
}
