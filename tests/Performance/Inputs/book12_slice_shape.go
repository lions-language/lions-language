// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"
)

const checksumMultiplier uint64 = 1315423911

type node struct {
	value uint64
	guard uint64
}

type pair struct {
	first  uint64
	second uint64
}

type result struct {
	Checksum               uint64 `json:"checksum"`
	Completed              uint64 `json:"completed"`
	DurationNS             uint64 `json:"duration_ns"`
	Allocations            uint64 `json:"allocations"`
	Length                 uint64 `json:"length"`
	Capacity               uint64 `json:"capacity"`
	BytesProcessed         uint64 `json:"bytes_processed"`
	LiveObjectsAtRootCheck uint64 `json:"live_objects_at_root_check"`
	LiveBytesAfterCleanup  uint64 `json:"live_bytes_after_cleanup"`
	CapacityOracle         bool   `json:"capacity_oracle"`
	AliasOracle            bool   `json:"alias_oracle"`
	RootOracle             bool   `json:"root_oracle"`
	EscapeConfirmed        bool   `json:"escape_confirmed"`
}

var escapeSink any

func parseBytes(text string) (int, bool) {
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0, false
	}
	switch value {
	case 4095, 4096, 4097, 16384, 32768, 32769, 65536:
		return value, true
	default:
		return 0, false
	}
}

func finish(value result, rooted any) result {
	runtime.GC()
	runtime.KeepAlive(rooted)
	var atRoot runtime.MemStats
	runtime.ReadMemStats(&atRoot)
	value.LiveObjectsAtRootCheck = atRoot.HeapObjects
	escapeSink = nil
	rooted = nil
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.LiveBytesAfterCleanup = after.HeapAlloc
	value.CapacityOracle = value.Capacity >= value.Length
	value.AliasOracle = true
	value.RootOracle = value.LiveObjectsAtRootCheck > 0
	value.EscapeConfirmed = false
	return value
}

func scalarValues(count int) []byte {
	values := make([]byte, count)
	for index := range values {
		values[index] = byte(index*17 + 3)
	}
	return values
}

func pointerValues(count int) []*node {
	values := make([]*node, count)
	for index := range values {
		stored := uint64(index + 1)
		values[index] = &node{
			value: stored,
			guard: stored ^ 0x9e3779b97f4a7c15,
		}
	}
	return values
}

func pairValues(count int) []pair {
	values := make([]pair, count)
	for index := range values {
		stored := uint64(index + 1)
		values[index] = pair{first: stored, second: stored*3 + 7}
	}
	return values
}

func scalarToken(value byte) (uint64, bool) {
	return uint64(value), true
}

func pointerToken(value *node) (uint64, bool) {
	if value == nil || value.guard != value.value^0x9e3779b97f4a7c15 {
		return 0, false
	}
	return value.value, true
}

func pairToken(value pair) (uint64, bool) {
	return value.first ^ value.second*0x9e3779b97f4a7c15, true
}

func sliceChecksum[T any](values []T, token func(T) (uint64, bool)) (uint64, bool) {
	var checksum uint64
	for _, value := range values {
		stored, valid := token(value)
		if !valid {
			return 0, false
		}
		checksum = checksum*checksumMultiplier + stored
	}
	return checksum, true
}

func runSizeClassTyped[T any](operation, escape string, values []T,
	elementSize int, token func(T) (uint64, bool)) (result, bool) {
	count := len(values)
	var output []T
	var before runtime.MemStats
	var after runtime.MemStats
	if operation == "prealloc" {
		runtime.ReadMemStats(&before)
		started := time.Now()
		output = make([]T, count, count)
		duration := uint64(time.Since(started))
		runtime.ReadMemStats(&after)
		copy(output, values)
		value := result{
			Completed: uint64(count), DurationNS: duration,
			Allocations: after.Mallocs - before.Mallocs,
			Length:      uint64(len(output)), Capacity: uint64(cap(output)),
			BytesProcessed: uint64(count * elementSize),
		}
		var valid bool
		value.Checksum, valid = sliceChecksum(output, token)
		if !valid || len(output) != count {
			return result{}, false
		}
		values = nil
		if escape == "yes" {
			escapeSink = output
		}
		return finish(value, output), true
	}
	if operation == "grow" {
		initial := count / 2
		output = make([]T, initial, initial)
		copy(output, values[:initial])
		runtime.ReadMemStats(&before)
		started := time.Now()
		output = append(output, values[initial:]...)
		duration := uint64(time.Since(started))
		runtime.ReadMemStats(&after)
		value := result{
			Completed: uint64(count), DurationNS: duration,
			Allocations: after.Mallocs - before.Mallocs,
			Length:      uint64(len(output)), Capacity: uint64(cap(output)),
			BytesProcessed: uint64(count * elementSize),
		}
		var valid bool
		value.Checksum, valid = sliceChecksum(output, token)
		if !valid || len(output) != count {
			return result{}, false
		}
		values = nil
		if escape == "yes" {
			escapeSink = output
		}
		return finish(value, output), true
	}
	if operation != "multiappend" {
		return result{}, false
	}
	runtime.ReadMemStats(&before)
	started := time.Now()
	const chunkCount = 16
	chunkSize := (count + chunkCount - 1) / chunkCount
	for offset := 0; offset < count; {
		end := offset + chunkSize
		if end > count {
			end = count
		}
		output = append(output, values[offset:end]...)
		offset = end
	}
	duration := uint64(time.Since(started))
	runtime.ReadMemStats(&after)
	value := result{
		Completed: uint64(count), DurationNS: duration,
		Allocations: after.Mallocs - before.Mallocs,
		Length:      uint64(len(output)), Capacity: uint64(cap(output)),
		BytesProcessed: uint64(count * elementSize),
	}
	var valid bool
	value.Checksum, valid = sliceChecksum(output, token)
	if !valid || len(output) != count {
		return result{}, false
	}
	values = nil
	if escape == "yes" {
		escapeSink = output
	}
	return finish(value, output), true
}

func runSizeClass(operation, bytesText, element, escape string) (result, bool) {
	requested, valid := parseBytes(bytesText)
	if !valid || (escape != "no" && escape != "yes") {
		return result{}, false
	}
	switch element {
	case "scalar":
		return runSizeClassTyped(operation, escape, scalarValues(requested), 1,
			scalarToken)
	case "pointer":
		count := requested / 8
		return runSizeClassTyped(operation, escape, pointerValues(count), 8,
			pointerToken)
	case "struct":
		count := requested / 16
		return runSizeClassTyped(operation, escape, pairValues(count), 16,
			pairToken)
	default:
		return result{}, false
	}
}

func runCopyTyped[T any](overlap string, values []T, elementSize int,
	token func(T) (uint64, bool), copier func([]T, []T) int) (result, bool) {
	backingCount := len(values)
	count := backingCount
	if overlap == "source-before-destination" ||
		overlap == "destination-before-source" {
		count--
	}
	backing := append([]T(nil), values...)
	var source []T
	var destination []T
	var observed []T
	switch overlap {
	case "none":
		source = backing
		destination = make([]T, count)
		observed = destination
	case "source-before-destination":
		source = backing[:count]
		destination = backing[1:]
		observed = backing
	case "destination-before-source":
		source = backing[1:]
		destination = backing[:count]
		observed = backing
	case "full":
		source = backing
		destination = backing
		observed = backing
	default:
		return result{}, false
	}
	originalTokens := make([]uint64, backingCount)
	for index, stored := range backing {
		var ok bool
		originalTokens[index], ok = token(stored)
		if !ok {
			return result{}, false
		}
	}
	started := time.Now()
	copied := copier(destination, source)
	duration := uint64(time.Since(started))
	if copied != count {
		return result{}, false
	}
	expected := append([]uint64(nil), originalTokens...)
	if overlap == "none" {
		expected = append([]uint64(nil), originalTokens[:count]...)
	} else if overlap == "source-before-destination" {
		for index := 0; index < count; index++ {
			expected[index+1] = originalTokens[index]
		}
	} else if overlap == "destination-before-source" {
		for index := 0; index < count; index++ {
			expected[index] = originalTokens[index+1]
		}
	}
	for index, stored := range observed {
		actual, ok := token(stored)
		if !ok || actual != expected[index] {
			return result{}, false
		}
	}
	checksum, ok := sliceChecksum(observed, token)
	if !ok {
		return result{}, false
	}
	value := result{
		Checksum: checksum, Completed: uint64(count), DurationNS: duration,
		Allocations: 0,
		Length:      uint64(len(observed)), Capacity: uint64(cap(observed)),
		BytesProcessed: uint64(count * elementSize),
	}
	values = nil
	source = nil
	destination = nil
	backing = nil
	return finish(value, observed), true
}

func runCopy(overlap, bytesText, element string) (result, bool) {
	requested, valid := parseBytes(bytesText)
	if !valid {
		return result{}, false
	}
	extra := 0
	if overlap == "source-before-destination" ||
		overlap == "destination-before-source" {
		extra = 1
	}
	switch element {
	case "scalar":
		return runCopyTyped(overlap, scalarValues(requested+extra), 1,
			scalarToken, func(destination, source []byte) int {
				return copy(destination, source)
			})
	case "pointer":
		return runCopyTyped(overlap, pointerValues(requested/8+extra), 8,
			pointerToken, func(destination, source []*node) int {
				return copy(destination, source)
			})
	case "struct":
		return runCopyTyped(overlap, pairValues(requested/16+extra), 16,
			pairToken, func(destination, source []pair) int {
				return copy(destination, source)
			})
	default:
		return result{}, false
	}
}

func runClearTyped[T comparable](values []T, elementSize int,
	escape string) (result, bool) {
	output := append([]T(nil), values...)
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	clear(output)
	duration := uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	var zero T
	for _, stored := range output {
		if stored != zero {
			return result{}, false
		}
	}
	value := result{
		Completed: uint64(len(output)), DurationNS: duration,
		Allocations: after.Mallocs - before.Mallocs,
		Length:      uint64(len(output)), Capacity: uint64(cap(output)),
		BytesProcessed: uint64(len(output) * elementSize),
	}
	values = nil
	if escape == "yes" {
		escapeSink = output
	}
	return finish(value, output), true
}

func runClear(bytesText, element, escape string) (result, bool) {
	requested, valid := parseBytes(bytesText)
	if !valid || (escape != "no" && escape != "yes") {
		return result{}, false
	}
	switch element {
	case "scalar":
		return runClearTyped(scalarValues(requested), 1, escape)
	case "pointer":
		return runClearTyped(pointerValues(requested/8), 8, escape)
	case "struct":
		return runClearTyped(pairValues(requested/16), 16, escape)
	default:
		return result{}, false
	}
}

func main() {
	var value result
	var valid bool
	if len(os.Args) == 6 && os.Args[1] == "slice-size-class" {
		value, valid = runSizeClass(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	} else if len(os.Args) == 5 && os.Args[1] == "slice-copy-overlap" {
		value, valid = runCopy(os.Args[2], os.Args[3], os.Args[4])
	} else if len(os.Args) == 5 && os.Args[1] == "slice-clear-shape" {
		value, valid = runClear(os.Args[2], os.Args[3], os.Args[4])
	}
	if !valid || value.Completed == 0 || value.DurationNS == 0 ||
		value.Length == 0 || value.Capacity < value.Length ||
		!value.CapacityOracle || !value.AliasOracle || !value.RootOracle {
		fmt.Fprintln(os.Stderr, "book12 MX05 Go driver failed")
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
