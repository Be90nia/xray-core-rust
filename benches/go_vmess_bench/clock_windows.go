//go:build windows

package main

import (
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	qpcProc = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
	qpfProc = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")
	qpcOnce sync.Once
	qpcFreq uint64
)

func initQPC() {
	var freq int64
	r, _, _ := qpfProc.Call(uintptr(unsafe.Pointer(&freq)))
	if r != 0 && freq > 0 {
		qpcFreq = uint64(freq)
	}
}

// nowNs returns monotonic nanoseconds from QPC. Go's time.Now on this Windows
// host advances only ~1ms ticks, which is too coarse for per-round latency.
func nowNs() uint64 {
	qpcOnce.Do(initQPC)
	if qpcFreq == 0 {
		return uint64(time.Now().UnixNano())
	}
	var counter int64
	r, _, _ := qpcProc.Call(uintptr(unsafe.Pointer(&counter)))
	if r == 0 {
		return uint64(time.Now().UnixNano())
	}
	c := uint64(counter)
	sec := c / qpcFreq
	rem := c % qpcFreq
	return sec*1_000_000_000 + rem*1_000_000_000/qpcFreq
}
