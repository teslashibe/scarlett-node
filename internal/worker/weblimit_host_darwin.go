package worker

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

const darwinPressureCritical = 4

type darwinHost struct{}

func NewHostSampler() HostSampler { return darwinHost{} }

func (darwinHost) Sample(time.Time) HostLoad {
	load := HostLoad{Memory: MemoryNormal}
	if raw, err := unix.SysctlRaw("vm.loadavg"); err == nil {
		load.CPU, load.CPUKnown = parseLoadavg(raw, runtime.NumCPU())
	}
	if level, err := unix.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil && level >= darwinPressureCritical {
		load.Memory = MemoryCritical
	} else if free, err := unix.SysctlUint32("kern.memorystatus_level"); err == nil && free <= 100 {

		load.Memory = memoryLevel(float64(free))
	}
	return load
}
