// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
)

func stringKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		joined := "lion" + string([]byte{'s'})
		checksum += uint64(len(joined))
	}
	return checksum
}

func sliceKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		values := append([]int64{}, int64(i), int64(i+1), int64(i+2))
		checksum += uint64(values[0]+values[1]+values[2]) + uint64(len(values))
	}
	return checksum
}

func mapKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		values := make(map[int64]int64)
		values[int64(i)] = int64(i) * 3
		checksum += uint64(values[int64(i)]) + uint64(len(values))
	}
	return checksum
}

type pair struct {
	left  int64
	right int64
}

func mapIntegerMatrixKernel(iterations uint64, entries int64, mode string) uint64 {
	var checksum uint64
	for turn := uint64(0); turn < iterations; turn++ {
		values := make(map[int64]int64)
		for key := int64(0); key < entries; key++ {
			values[key] = int64(turn) + key*3 + 7
		}
		if mode == "churn" {
			for key := int64(0); key < entries; key++ {
				delete(values, key)
				values[key] = int64(turn) + key*5 + 11
			}
		}
		for index := int64(0); index < entries; index++ {
			key := index
			if mode == "miss" {
				key += entries
			}
			value, found := values[key]
			if found {
				checksum += uint64(value) + 1
			} else {
				checksum++
			}
		}
		checksum += uint64(len(values))
	}
	return checksum
}

func mapPairMatrixKernel(iterations uint64, entries int64) uint64 {
	var checksum uint64
	for turn := uint64(0); turn < iterations; turn++ {
		values := make(map[pair]int64)
		for index := int64(0); index < entries; index++ {
			key := pair{left: index, right: index*2 + 1}
			values[key] = int64(turn) + index*7 + 3
		}
		for index := int64(0); index < entries; index++ {
			key := pair{left: index, right: index*2 + 1}
			value, found := values[key]
			if !found {
				os.Exit(1)
			}
			checksum += uint64(value) + 1
		}
		checksum += uint64(len(values))
	}
	return checksum
}

func mapInterfaceMatrixKernel(iterations uint64, entries int64) uint64 {
	var checksum uint64
	for turn := uint64(0); turn < iterations; turn++ {
		values := make(map[any]int64)
		for index := int64(0); index < entries; index++ {
			values[index] = int64(turn) + index*11 + 5
		}
		for index := int64(0); index < entries; index++ {
			value, found := values[index]
			if !found {
				os.Exit(1)
			}
			checksum += uint64(value) + 1
		}
		checksum += uint64(len(values))
	}
	return checksum
}

func mapStringMatrixKernel(iterations uint64, entries int64) uint64 {
	keys := make([]string, entries)
	for index := int64(0); index < entries; index++ {
		keys[index] = "matrix-key-" + strconv.FormatInt(index, 10)
	}
	var checksum uint64
	for turn := uint64(0); turn < iterations; turn++ {
		values := make(map[string]int64)
		for index := int64(0); index < entries; index++ {
			values[keys[index]] = int64(turn) + index*13 + 9
		}
		for index := int64(0); index < entries; index++ {
			value, found := values[keys[index]]
			if !found {
				os.Exit(1)
			}
			checksum += uint64(value) + 1
		}
		checksum += uint64(len(values))
	}
	return checksum
}

func sliceMatrixKernel(iterations uint64, mode string) uint64 {
	const entries = 64
	var checksum uint64
	for turn := uint64(0); turn < iterations; turn++ {
		values := make([]int64, entries+1)
		for index := 0; index < entries; index++ {
			values[index] = int64(turn) + int64(index) + 1
		}
		switch mode {
		case "copy":
			copied := copy(values[1:], values[:entries])
			checksum += uint64(values[1]) + uint64(values[entries]) + uint64(copied)
		case "clear":
			clear(values[:entries])
			for index := 0; index < entries; index++ {
				checksum += uint64(values[index])
			}
			checksum += entries
		case "preallocated":
			result := make([]int64, 0, entries)
			result = append(result, values[:entries]...)
			checksum += uint64(result[0]+result[entries-1]) + uint64(len(result))
		case "grow":
			var result []int64
			for index := 0; index < entries; index++ {
				result = append(result, values[index])
			}
			checksum += uint64(result[0]+result[entries-1]) + uint64(len(result))
		default:
			os.Exit(2)
		}
	}
	return checksum
}

func interfaceKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		var boxed any = int64(i)
		checksum += uint64(boxed.(int64)) + 1
	}
	return checksum
}

func closureKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		captured := int64(i)
		closure := func(argument int64) int64 { return captured + argument }
		checksum += uint64(closure(2))
	}
	return checksum
}

func deferOnce() (sum int64) {
	defer func(value int64) { sum += value }(1)
	defer func(value int64) { sum += value }(2)
	return
}

func deferKernel(iterations uint64) uint64 {
	var checksum uint64
	for i := uint64(0); i < iterations; i++ {
		checksum += uint64(deferOnce())
	}
	return checksum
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
	case "string":
		checksum = stringKernel(iterations)
	case "slice":
		checksum = sliceKernel(iterations)
	case "map":
		checksum = mapKernel(iterations)
	case "map-int-1":
		checksum = mapIntegerMatrixKernel(iterations, 1, "hit")
	case "map-int-8":
		checksum = mapIntegerMatrixKernel(iterations, 8, "hit")
	case "map-int-64":
		checksum = mapIntegerMatrixKernel(iterations, 64, "hit")
	case "map-int-1024":
		checksum = mapIntegerMatrixKernel(iterations, 1024, "hit")
	case "map-miss-64":
		checksum = mapIntegerMatrixKernel(iterations, 64, "miss")
	case "map-churn-64":
		checksum = mapIntegerMatrixKernel(iterations, 64, "churn")
	case "map-pair-64":
		checksum = mapPairMatrixKernel(iterations, 64)
	case "map-interface-int-64":
		checksum = mapInterfaceMatrixKernel(iterations, 64)
	case "map-string-64":
		checksum = mapStringMatrixKernel(iterations, 64)
	case "slice-prealloc-64":
		checksum = sliceMatrixKernel(iterations, "preallocated")
	case "slice-grow-64":
		checksum = sliceMatrixKernel(iterations, "grow")
	case "slice-copy-overlap-64":
		checksum = sliceMatrixKernel(iterations, "copy")
	case "slice-clear-64":
		checksum = sliceMatrixKernel(iterations, "clear")
	case "interface":
		checksum = interfaceKernel(iterations)
	case "closure":
		checksum = closureKernel(iterations)
	case "defer":
		checksum = deferKernel(iterations)
	default:
		os.Exit(2)
	}
	runtime.ReadMemStats(&after)
	fmt.Printf("checksum=%d allocations=%d\n", checksum, after.Mallocs-before.Mallocs)
}
