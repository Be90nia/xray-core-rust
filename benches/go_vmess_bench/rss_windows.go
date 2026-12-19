//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

type processMemoryCounters struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

var (
	psapi                = syscall.NewLazyDLL("psapi.dll")
	procGetProcessMemory = psapi.NewProc("GetProcessMemoryInfo")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProc   = kernel32.NewProc("GetCurrentProcess")
)

// currentRSSMiB returns this process's working set in MiB.
func currentRSSMiB() float64 {
	var c processMemoryCounters
	c.Cb = uint32(unsafe.Sizeof(c))
	h, _, _ := procGetCurrentProc.Call()
	r, _, _ := procGetProcessMemory.Call(h, uintptr(unsafe.Pointer(&c)), uintptr(c.Cb))
	if r == 0 {
		return 0
	}
	return float64(c.WorkingSetSize) / 1024.0 / 1024.0
}
