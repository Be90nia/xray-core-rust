//go:build !windows

package main

import "time"

func nowNs() uint64 {
	return uint64(time.Now().UnixNano())
}
