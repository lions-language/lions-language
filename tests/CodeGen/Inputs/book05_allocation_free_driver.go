// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintf(os.Stderr, "usage: %s <integer|branch|call> <iterations> <seed>\n", os.Args[0])
		os.Exit(2)
	}
	iterations, error := strconv.ParseInt(os.Args[2], 10, 64)
	if error != nil || iterations <= 0 {
		fmt.Fprintln(os.Stderr, "invalid benchmark iterations")
		os.Exit(2)
	}
	seedBits, error := strconv.ParseUint(os.Args[3], 0, 64)
	if error != nil {
		fmt.Fprintln(os.Stderr, "invalid benchmark seed")
		os.Exit(2)
	}
	seed := int64(seedBits)
	var checksum int64
	var benchmark string
	start := time.Now()
	switch os.Args[1] {
	case "integer":
		checksum = benchInteger(seed, iterations)
		benchmark = "BenchmarkBook05IntegerMix"
	case "branch":
		checksum = benchBranch(seed, iterations)
		benchmark = "BenchmarkBook05BranchMix"
	case "call":
		checksum = benchCall(seed, iterations)
		benchmark = "BenchmarkBook05CallMultiReturn"
	default:
		fmt.Fprintf(os.Stderr, "unknown benchmark kernel: %s\n", os.Args[1])
		os.Exit(2)
	}
	elapsed := time.Since(start)
	fmt.Printf("checksum=%d\n", uint64(checksum))
	fmt.Printf("%s %d %.9f ns/op\n", benchmark, iterations,
		float64(elapsed.Nanoseconds())/float64(iterations))
}
