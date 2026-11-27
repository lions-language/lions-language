// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"
)

const (
	mapEntries   = 512
	sliceEntries = 16384
)

type node struct {
	value uint64
	guard uint64
}

type observation struct {
	Checksum               uint64 `json:"checksum"`
	Completed              uint64 `json:"completed"`
	DurationNS             uint64 `json:"duration_ns"`
	Allocations            uint64 `json:"allocations"`
	OperationCollections   uint64 `json:"operation_collections"`
	LiveObjectsAtRootCheck uint64 `json:"live_objects_at_root_check"`
	LiveBytesAfterCleanup  uint64 `json:"live_bytes_after_cleanup"`
	Finalizers             uint64 `json:"finalizers"`
	PhaseConfirmed         bool   `json:"phase_confirmed"`
	RootOracle             bool   `json:"root_oracle"`
	FinalizerOracle        bool   `json:"finalizer_oracle"`
	AliasOracle            bool   `json:"alias_oracle"`
}

var finalized atomic.Uint64

func nodeFinalizer(*node) {
	finalized.Add(1)
}

func newNode(value uint64) *node {
	return &node{value: value, guard: value ^ 0x9e3779b97f4a7c15}
}

func validNode(value *node, expected uint64) bool {
	return value != nil && value.value == expected &&
		value.guard == expected^0x9e3779b97f4a7c15
}

func startGC(markActive bool) (<-chan struct{}, uint32) {
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	if !markActive {
		return nil, before.NumGC
	}
	done := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		runtime.GC()
		close(done)
	}()
	<-started
	return done, before.NumGC
}

func finishGC(done <-chan struct{}, before uint32, markActive bool) (uint64, bool) {
	if done != nil {
		<-done
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	cycles := uint64(after.NumGC - before)
	return cycles, (!markActive && cycles == 0) || (markActive && cycles >= 1)
}

func awaitFinalizers(expected uint64) bool {
	for attempt := 0; attempt < 40 && finalized.Load() < expected; attempt++ {
		runtime.GC()
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	return finalized.Load() == expected
}

func pointerKey(value *node) *node    { return value }
func interfaceKey(value *node) any    { return value }
func pointerValue(value *node) *node  { return value }
func interfaceValue(value *node) any  { return value }
func unwrapPointer(value *node) *node { return value }
func unwrapInterface(value any) *node {
	result, _ := value.(*node)
	return result
}

func mapChecksum[K comparable, V any](values map[K]V, unwrapKey func(K) *node,
	unwrapValue func(V) *node) (uint64, bool) {
	var checksum uint64
	count := 0
	for key, value := range values {
		keyNode := unwrapKey(key)
		valueNode := unwrapValue(value)
		if keyNode == nil || valueNode == nil {
			return 0, false
		}
		checksum += keyNode.value + valueNode.value
		count++
	}
	return checksum, count == mapEntries
}

func runTypedMap[K comparable, V any](markActive bool, wrapKey func(*node) K,
	wrapValue func(*node) V, unwrapKey func(K) *node,
	unwrapValue func(V) *node) (observation, bool) {
	finalized.Store(0)
	values := make(map[K]V, mapEntries)
	keys := make([]*node, mapEntries)
	initial := make([]*node, mapEntries)
	replacements := make([]*node, mapEntries)
	for index := 0; index < mapEntries/2; index++ {
		keys[index] = newNode(uint64(index + 1))
		initial[index] = newNode(uint64(100000 + index))
		values[wrapKey(keys[index])] = wrapValue(initial[index])
	}
	replacements[0] = newNode(200000)
	replacements[mapEntries-1] = newNode(200000 + mapEntries - 1)
	runtime.SetFinalizer(replacements[0], nodeFinalizer)
	runtime.SetFinalizer(replacements[mapEntries-1], nodeFinalizer)

	var allocationsBefore runtime.MemStats
	runtime.ReadMemStats(&allocationsBefore)
	done, gcBefore := startGC(markActive)
	started := time.Now()
	for index := mapEntries / 2; index < mapEntries; index++ {
		keys[index] = newNode(uint64(index + 1))
		initial[index] = newNode(uint64(100000 + index))
		values[wrapKey(keys[index])] = wrapValue(initial[index])
	}
	for index := 0; index < mapEntries; index++ {
		if replacements[index] == nil {
			replacements[index] = newNode(uint64(200000 + index))
		}
		values[wrapKey(keys[index])] = wrapValue(replacements[index])
	}
	var checksum uint64
	for index := 0; index < mapEntries; index++ {
		observed, found := values[wrapKey(keys[index])]
		valueNode := unwrapValue(observed)
		if !found || !validNode(keys[index], uint64(index+1)) ||
			!validNode(valueNode, uint64(200000+index)) {
			return observation{}, false
		}
		checksum += keys[index].value + valueNode.value
	}
	duration := time.Since(started)
	var allocationsAfter runtime.MemStats
	runtime.ReadMemStats(&allocationsAfter)
	cycles, cycleOK := finishGC(done, gcBefore, markActive)
	if !cycleOK {
		return observation{}, false
	}

	keys = nil
	initial = nil
	replacements = nil
	runtime.GC()
	var rootStats runtime.MemStats
	runtime.ReadMemStats(&rootStats)
	if finalized.Load() != 0 {
		return observation{}, false
	}
	rootedChecksum, rootOK := mapChecksum(values, unwrapKey, unwrapValue)
	if !rootOK || rootedChecksum != checksum {
		return observation{}, false
	}
	checksum += rootedChecksum
	clear(values)
	values = nil
	if !awaitFinalizers(2) {
		return observation{}, false
	}

	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return observation{
		Checksum:               checksum,
		Completed:              mapEntries/2 + mapEntries + mapEntries,
		DurationNS:             uint64(duration),
		Allocations:            allocationsAfter.Mallocs - allocationsBefore.Mallocs,
		OperationCollections:   cycles,
		LiveObjectsAtRootCheck: rootStats.HeapObjects,
		LiveBytesAfterCleanup:  after.HeapAlloc,
		Finalizers:             finalized.Load(),
		PhaseConfirmed:         !markActive,
		RootOracle:             true,
		FinalizerOracle:        true,
		AliasOracle:            true,
	}, true
}

func runMap(keyShape, valueShape, gcMode string) (observation, bool) {
	markActive := gcMode == "mark-active"
	if !markActive && gcMode != "idle" {
		return observation{}, false
	}
	switch keyShape + "/" + valueShape {
	case "pointer/pointer":
		return runTypedMap(markActive, pointerKey, pointerValue, unwrapPointer, unwrapPointer)
	case "pointer/interface-pointer":
		return runTypedMap(markActive, pointerKey, interfaceValue, unwrapPointer, unwrapInterface)
	case "interface-pointer/pointer":
		return runTypedMap(markActive, interfaceKey, pointerValue, unwrapInterface, unwrapPointer)
	case "interface-pointer/interface-pointer":
		return runTypedMap(markActive, interfaceKey, interfaceValue, unwrapInterface, unwrapInterface)
	default:
		return observation{}, false
	}
}

func sliceFixture(operation string, setFinalizers bool) []*node {
	values := make([]*node, sliceEntries)
	for index := range values {
		values[index] = newNode(uint64(index + 1))
	}
	if !setFinalizers {
		return values
	}
	first, second := 0, sliceEntries-1
	if operation == "copy-forward" {
		first = sliceEntries - 2
	} else if operation == "copy-backward" {
		second = 1
	}
	runtime.SetFinalizer(values[first], nodeFinalizer)
	runtime.SetFinalizer(values[second], nodeFinalizer)
	return values
}

func appendFixture(firstFinalizer, secondFinalizer *node) []*node {
	values := make([]*node, sliceEntries)
	for index := range values {
		value := uint64(sliceEntries + index + 1)
		if index == 0 {
			values[index] = firstFinalizer
		} else if index+1 == sliceEntries {
			values[index] = secondFinalizer
		} else {
			values[index] = newNode(value)
		}
	}
	return values
}

func sliceChecksum(values []*node) (uint64, bool) {
	var checksum uint64
	for _, value := range values {
		if value == nil || value.guard != value.value^0x9e3779b97f4a7c15 {
			return 0, false
		}
		checksum += value.value
	}
	return checksum, true
}

func runSlice(operation, gcMode string) (observation, bool) {
	markActive := gcMode == "mark-active"
	if !markActive && gcMode != "idle" {
		return observation{}, false
	}
	if operation != "append" && operation != "copy-forward" &&
		operation != "copy-backward" && operation != "copy-self" &&
		operation != "clear" {
		return observation{}, false
	}
	finalized.Store(0)
	values := sliceFixture(operation, operation != "append")
	var appendFinalizers [2]*node
	if operation == "append" {
		appendFinalizers[0] = newNode(sliceEntries + 1)
		appendFinalizers[1] = newNode(2 * sliceEntries)
		runtime.SetFinalizer(appendFinalizers[0], nodeFinalizer)
		runtime.SetFinalizer(appendFinalizers[1], nodeFinalizer)
	}
	var allocationsBefore runtime.MemStats
	runtime.ReadMemStats(&allocationsBefore)
	done, gcBefore := startGC(markActive)
	started := time.Now()
	var completed int
	switch operation {
	case "append":
		appended := appendFixture(appendFinalizers[0], appendFinalizers[1])
		values = append(values, appended...)
		completed = len(appended)
	case "copy-forward":
		completed = copy(values[:len(values)-1], values[1:])
	case "copy-backward":
		completed = copy(values[1:], values[:len(values)-1])
	case "copy-self":
		completed = copy(values, values)
	case "clear":
		clear(values)
		completed = len(values)
	}
	duration := time.Since(started)
	var allocationsAfter runtime.MemStats
	runtime.ReadMemStats(&allocationsAfter)
	cycles, cycleOK := finishGC(done, gcBefore, markActive)
	if !cycleOK || completed == 0 {
		return observation{}, false
	}
	checksum := uint64(0)
	var rootObjects uint64
	if operation != "clear" {
		var checksumOK bool
		checksum, checksumOK = sliceChecksum(values)
		if !checksumOK {
			return observation{}, false
		}
		runtime.GC()
		var rootStats runtime.MemStats
		runtime.ReadMemStats(&rootStats)
		rootObjects = rootStats.HeapObjects
		if finalized.Load() != 0 {
			return observation{}, false
		}
		rootChecksum, rootOK := sliceChecksum(values)
		if !rootOK || rootChecksum != checksum {
			return observation{}, false
		}
		clear(values)
	}
	appendFinalizers = [2]*node{}
	values = nil
	if !awaitFinalizers(2) {
		return observation{}, false
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if rootObjects == 0 {
		rootObjects = after.HeapObjects
	}
	return observation{
		Checksum:               checksum,
		Completed:              uint64(completed),
		DurationNS:             uint64(duration),
		Allocations:            allocationsAfter.Mallocs - allocationsBefore.Mallocs,
		OperationCollections:   cycles,
		LiveObjectsAtRootCheck: rootObjects,
		LiveBytesAfterCleanup:  after.HeapAlloc,
		Finalizers:             finalized.Load(),
		PhaseConfirmed:         !markActive,
		RootOracle:             true,
		FinalizerOracle:        true,
		AliasOracle:            true,
	}, true
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)
	runtime.GC()
	var result observation
	var ok bool
	if len(os.Args) == 5 && os.Args[1] == "pointer-map-active-gc" {
		result, ok = runMap(os.Args[2], os.Args[3], os.Args[4])
	} else if len(os.Args) == 4 && os.Args[1] == "pointer-slice-active-gc" {
		result, ok = runSlice(os.Args[2], os.Args[3])
	} else {
		os.Exit(2)
	}
	if !ok || json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
