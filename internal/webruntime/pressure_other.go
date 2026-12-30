//go:build !darwin

package webruntime

func memoryPressure() int { return 0 }
