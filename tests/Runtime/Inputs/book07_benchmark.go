// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
)

func allocationKernel(iterations uint64, collect bool) uint64 {
	values := make([]*uint64, 0, iterations)
	var checksum uint64
	for index := uint64(0); index < iterations; index++ {
		value := new(uint64)
		*value = index + 1
		values = append(values, value)
		checksum += *value
	}
	if collect {
		values = nil
		runtime.GC()
	}
	runtime.KeepAlive(values)
	return checksum
}

//go:noinline
func recursiveStack(depth uint64) uint64 {
	if depth == 0 {
		return 0
	}
	value := depth
	return value + recursiveStack(depth-1)
}

func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	iterations, err := strconv.ParseUint(os.Args[2], 10, 64)
	if err != nil || iterations == 0 {
		os.Exit(2)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var checksum uint64
	switch os.Args[1] {
	case "allocation":
		checksum = allocationKernel(iterations, false)
	case "collection":
		checksum = allocationKernel(iterations, true)
	case "stack":
		checksum = recursiveStack(iterations)
	default:
		os.Exit(2)
	}
	runtime.ReadMemStats(&after)
	fmt.Printf("checksum=%d allocations=%d\n", checksum, after.Mallocs-before.Mallocs)
}
