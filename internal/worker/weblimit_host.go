package worker

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
	"time"
)

const (
	webMemoryWarnPercent     = 15
	webMemoryCriticalPercent = 5

	webCPUSpan = 5 * time.Second
)

func memoryLevel(availablePercent float64) MemoryLevel {
	switch {
	case availablePercent < webMemoryCriticalPercent:
		return MemoryCritical
	case availablePercent < webMemoryWarnPercent:
		return MemoryWarn
	}
	return MemoryNormal
}

type cpuWindow struct {
	at          time.Time
	busy, total uint64
	use         float64
	known       bool
}

func (w *cpuWindow) observe(now time.Time, busy, total uint64) (float64, bool) {
	switch {
	case w.at.IsZero() || now.Before(w.at) || busy < w.busy || total < w.total:

		w.at, w.busy, w.total = now, busy, total
	case now.Sub(w.at) >= webCPUSpan && total > w.total:
		w.use, w.known = min(1, float64(busy-w.busy)/float64(total-w.total)), true
		w.at, w.busy, w.total = now, busy, total
	}
	return w.use, w.known
}

func parseLoadavg(raw []byte, cpus int) (float64, bool) {
	if len(raw) < 24 || cpus < 1 {
		return 0, false
	}
	scale := binary.LittleEndian.Uint64(raw[16:24])
	if scale == 0 {
		return 0, false
	}
	load := float64(binary.LittleEndian.Uint32(raw[0:4])) / float64(scale)
	return min(1, load/float64(cpus)), true
}

func parseProcStat(raw []byte) (busy, total uint64, ok bool) {
	line, _, _ := bytes.Cut(raw, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) < 9 || fields[0] != "cpu" {
		return 0, 0, false
	}
	var v [8]uint64
	for i := range v {
		n, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		v[i] = n
	}
	for _, n := range v {
		total += n
	}
	idle := v[3] + v[4]
	if total == 0 || idle > total {
		return 0, 0, false
	}
	return total - idle, total, true
}

func parseMeminfo(raw []byte) (available, total uint64, ok bool) {
	var haveAvailable, haveTotal bool
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemAvailable:":
			available, haveAvailable = n, true
		case "MemTotal:":
			total, haveTotal = n, true
		}
	}
	return available, total, haveAvailable && haveTotal && total > 0 && available <= total
}
