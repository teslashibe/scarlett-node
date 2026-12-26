package webruntime

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeCgroupRoot writes files (path relative to the root, contents) under a
// new directory standing in for "/".
func fakeCgroupRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, contents := range files {
		file := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const pod24 = uint64(24 << 30)

// The cgroup limit is read from cgroup v2's memory.max at the process's own
// cgroup and its ancestors (the tightest wins), else from cgroup v1's
// memory.limit_in_bytes; "max", the v1 sentinel, junk and missing files are
// no limit, and the walk never leaves /sys/fs/cgroup.
func TestCgroupMemoryLimit(t *testing.T) {
	const scope = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-abc.scope"
	v24, v16 := strconv.FormatUint(pod24, 10)+"\n", strconv.FormatUint(16<<30, 10)+"\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  uint64
	}{
		{"v2 namespaced container", map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": v24}, pod24},
		{"v2 limit on the pod, not the container", map[string]string{"proc/self/cgroup": "0::" + scope + "\n",
			"sys/fs/cgroup" + scope + "/memory.max":                                                          "max\n",
			"sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/memory.max": v24}, pod24},
		{"v2 container tighter than the pod", map[string]string{"proc/self/cgroup": "0::" + scope + "\n",
			"sys/fs/cgroup" + scope + "/memory.max":                                                          v16,
			"sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/memory.max": v24}, 16 << 30},
		{"v2 path absent under a container mount", map[string]string{"proc/self/cgroup": "0::" + scope + "\n", "sys/fs/cgroup/memory.max": v24}, pod24},
		{"v2 unlimited", map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "max\n"}, 0},
		{"v2 unlimited wins over v1", map[string]string{"proc/self/cgroup": "0::/\n5:memory:/\n", "sys/fs/cgroup/memory.max": "max\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": v24}, 0},
		{"v1 nested", map[string]string{"proc/self/cgroup": "12:memory:/kubepods/burstable/pod1/abc\n11:cpu,cpuacct:/kubepods/burstable/pod1/abc\n",
			"sys/fs/cgroup/memory/kubepods/burstable/pod1/abc/memory.limit_in_bytes": v24}, pod24},
		{"v1 combined controllers", map[string]string{"proc/self/cgroup": "7:cpuacct,memory:/docker/abc\n",
			"sys/fs/cgroup/memory/docker/abc/memory.limit_in_bytes": v24}, pod24},
		{"v1 namespaced", map[string]string{"proc/self/cgroup": "9:memory:/\n", "sys/fs/cgroup/memory/memory.limit_in_bytes": v24}, pod24},
		{"v1 unlimited sentinel", map[string]string{"proc/self/cgroup": "9:memory:/\n", "sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n"}, 0},
		{"hybrid: v2 without memory, v1 memory", map[string]string{"proc/self/cgroup": "0::/user.slice\n4:memory:/user.slice\n",
			"sys/fs/cgroup/memory/user.slice/memory.limit_in_bytes": v16}, 16 << 30},
		{"no cgroup files", map[string]string{"proc/self/cgroup": "0::/\n"}, 0},
		{"no /proc/self/cgroup", map[string]string{"sys/fs/cgroup/memory.max": v24}, pod24},
		{"junk", map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "24G\n"}, 0},
		{"zero", map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "0\n"}, 0},
		{"traversal stays under /sys/fs/cgroup", map[string]string{"proc/self/cgroup": "0::/../../../etc\n",
			"etc/memory.max": "1073741824\n", "sys/fs/cgroup/memory.max": v24}, pod24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cgroupMemoryLimit(fakeCgroupRoot(t, tc.files)); got != tc.want {
				t.Fatalf("limit %d, want %d", got, tc.want)
			}
		})
	}
}

// The effective memory is min(host, limit); no limit, or one at or above
// the host's memory, leaves the host's.
func TestEffectiveMemory(t *testing.T) {
	host := uint64(128 << 30)
	for limit, want := range map[uint64]uint64{0: host, pod24: pod24, host: host, host + 1: host, 1 << 62: host, 16 << 30: 16 << 30} {
		if got := effectiveMemory(host, limit); got != want {
			t.Errorf("limit %d: %d, want %d", limit, got, want)
		}
	}
}

// A 24 GiB pod on a 128 GiB host: the browser plans for 24 GiB,
// passes the 8 GiB minimum, and at 4, 8 and 16 pages recycles and is killed
// strictly inside the pod's limit. The host's memory alone would have put
// the kill size at 32 GiB, above the limit.
func TestPodThresholdsStayInsideTheCgroupLimit(t *testing.T) {
	host := uint64(128 << 30)
	root := fakeCgroupRoot(t, map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": strconv.FormatUint(pod24, 10) + "\n"})
	memory := effectiveMemory(host, cgroupMemoryLimit(root))
	if memory != pod24 || memory < minPhysical {
		t.Fatalf("effective memory %d", memory)
	}
	for _, c := range []struct {
		capacity      int
		recycle, kill float64
	}{{4, 4.25, 6}, {8, 7.25, 8.75}, {16, 13.25, 14.75}} {
		recycle, kill := Thresholds(c.capacity, memory)
		if float64(recycle)/gib != c.recycle || float64(kill)/gib != c.kill || !(0 < recycle && recycle < kill && kill < pod24) {
			t.Errorf("capacity %d: recycle %v, kill %v GiB", c.capacity, float64(recycle)/gib, float64(kill)/gib)
		}
		if _, hostKill := Thresholds(c.capacity, host); hostKill != 32<<30 {
			t.Errorf("capacity %d on the host alone: kill %v GiB", c.capacity, float64(hostKill)/gib)
		}
	}
}

// physicalMemory on this machine is the host's memory or a lower cgroup
// limit, never more than the host's.
func TestPhysicalMemoryIsBoundedByTheHost(t *testing.T) {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		t.Skip(err)
	}
	host := uint64(info.Totalram) * uint64(info.Unit)
	got, err := physicalMemory()
	if err != nil || got == 0 || got > host {
		t.Fatalf("physical memory %d of host %d: %v", got, host, err)
	}
	if limit := cgroupMemoryLimit("/"); limit > 0 && limit < host && got != limit {
		t.Fatalf("physical memory %d, cgroup limit %d", got, limit)
	}
}
