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

// processTable reads parent and group from /proc/<pid>/stat. Memory is read
// per descendant (Pss, so shared pages are not counted once per process).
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
	// The command name may hold spaces or parentheses; fields follow the last ')'.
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

// physicalMemory is the memory the browser tier may plan for: the host's
// physical memory, or the node's cgroup memory limit when that is lower (a
// container's limit, such as a 24 GiB pod on a 128 GiB host). Memory
// detection, the automatic capacity and the recycle and kill sizes all use it.
func physicalMemory() (uint64, error) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0, err
	}
	host := uint64(info.Totalram) * uint64(info.Unit)
	return effectiveMemory(host, cgroupMemoryLimit("/")), nil
}

// effectiveMemory is min(host, limit), where a limit of 0 (none found) or of
// at least host (unlimited, or a sentinel) leaves host.
func effectiveMemory(host, limit uint64) uint64 {
	if limit > 0 && limit < host {
		return limit
	}
	return host
}

// cgroupUnlimited is the smallest value read as no limit: cgroup v1 reports
// an unlimited memory.limit_in_bytes as a page-rounded 2^63-1.
const cgroupUnlimited = 1 << 60

// cgroupDepth bounds the walk from a cgroup to its root.
const cgroupDepth = 64

// cgroupMemoryLimit is the tightest memory limit on this process's cgroup,
// read under root ("/" outside tests), or 0 when there is none. With cgroup
// v2 it reads memory.max at the process's own cgroup (its "0::" entry in
// /proc/self/cgroup) and each ancestor up to /sys/fs/cgroup itself, which is
// the container's own cgroup when the container has a cgroup namespace;
// "max" is no limit. Without any cgroup v2 memory.max it reads cgroup v1's
// memory.limit_in_bytes the same way under /sys/fs/cgroup/memory. A value
// that does not parse, is 0 or is at least cgroupUnlimited is no limit.
func cgroupMemoryLimit(root string) uint64 {
	own, _ := os.ReadFile(filepath.Join(root, "proc", "self", "cgroup"))
	v2, v1 := cgroupPaths(string(own))
	if limit, found := cgroupLimitUp(filepath.Join(root, "sys", "fs", "cgroup"), v2, "memory.max"); found {
		return limit
	}
	limit, _ := cgroupLimitUp(filepath.Join(root, "sys", "fs", "cgroup", "memory"), v1, "memory.limit_in_bytes")
	return limit
}

// cgroupPaths reads /proc/self/cgroup: the cgroup v2 path ("0::/path") and
// the v1 memory controller's ("N:...memory...:/path"), each "/" when absent.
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

// cgroupLimitUp reads name in the cgroup at rel under base and in each of its
// ancestors, base included, and returns the smallest limit found. found
// reports whether any of those files was read, limited or not.
func cgroupLimitUp(base, rel, name string) (limit uint64, found bool) {
	// Clean on a rooted path drops any "..", so the walk stays under base.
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

// readCgroupLimit reads one limit file: ok when it exists and holds a byte
// count or "max"; value 0 when that is no limit.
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
