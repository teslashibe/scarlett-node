//go:build !darwin && !linux && !windows

package worker

import "time"

type unknownHost struct{}

func NewHostSampler() HostSampler { return unknownHost{} }

func (unknownHost) Sample(time.Time) HostLoad { return HostLoad{Memory: MemoryNormal} }
