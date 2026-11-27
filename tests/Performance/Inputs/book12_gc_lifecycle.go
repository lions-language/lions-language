// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	automaticOperationsPerAllocator = 8192
	mutationOperationsPerAllocator  = 2048
	assistOperationsPerAllocator    = 4096
	sinkSlotsPerAllocator           = 64
)

type payload struct {
	value   uint64
	guard   uint64
	padding [126]uint64
}

type mutationNode struct {
	next  *mutationNode
	value uint64
	guard uint64
}

type assistNode struct {
	next    *assistNode
	value   uint64
	guard   uint64
	padding [125]uint64
}

type observation struct {
	Checksum               uint64 `json:"checksum"`
	Completed              uint64 `json:"completed"`
	MutatorWallNS          uint64 `json:"mutator_wall_ns"`
	Allocations            uint64 `json:"allocations"`
	CollectionCount        uint64 `json:"collection_count"`
	ConcurrentCycles       uint64 `json:"concurrent_cycles"`
	AssistCount            uint64 `json:"assist_count"`
	AssistTimeNS           uint64 `json:"assist_time_ns"`
	PauseP99NS             uint64 `json:"pause_p99_ns"`
	LiveObjectsAtRootCheck uint64 `json:"live_objects_at_root_check"`
	LiveBytesAfterCleanup  uint64 `json:"live_bytes_after_cleanup"`
	RootOracle             bool   `json:"root_oracle"`
	PhaseConfirmed         bool   `json:"phase_confirmed"`
	AssistConfirmed        bool   `json:"assist_confirmed"`
}

func parseAllocators(value string) int {
	parsed, error := strconv.Atoi(value)
	if error != nil || (parsed != 1 && parsed != 4 && parsed != 8) {
		return 0
	}
	return parsed
}

func automaticLiveCount(value string) int {
	switch value {
	case "small":
		return 64
	case "medium":
		return 512
	case "large":
		return 4096
	default:
		return 0
	}
}

func mutationLiveCount(value string) int {
	switch value {
	case "small":
		return 64
	case "medium":
		return 256
	case "large":
		return 1024
	default:
		return 0
	}
}

func newPayload(value uint64) *payload {
	result := &payload{value: value, guard: value ^ 0x9e3779b97f4a7c15}
	result.padding[0] = value ^ 0xa5a5a5a5a5a5a5a5
	return result
}

func validPayload(value *payload, expected uint64) bool {
	return value != nil && value.value == expected &&
		value.guard == expected^0x9e3779b97f4a7c15 &&
		value.padding[0] == expected^0xa5a5a5a5a5a5a5a5
}

func newMutationNode(value uint64) *mutationNode {
	return &mutationNode{value: value, guard: value ^ 0x9e3779b97f4a7c15}
}

func validMutationNode(value *mutationNode, expected uint64) bool {
	return value != nil && value.value == expected &&
		value.guard == expected^0x9e3779b97f4a7c15
}

func newAssistNode(value uint64) *assistNode {
	result := &assistNode{value: value, guard: value ^ 0x9e3779b97f4a7c15}
	result.padding[0] = value ^ 0xa5a5a5a5a5a5a5a5
	return result
}

func validAssistNode(value *assistNode, expected uint64) bool {
	return value != nil && value.value == expected &&
		value.guard == expected^0x9e3779b97f4a7c15 &&
		value.padding[0] == expected^0xa5a5a5a5a5a5a5a5
}

func pauseP99(workers [][]uint64) uint64 {
	var combined []uint64
	for _, values := range workers {
		combined = append(combined, values...)
	}
	if len(combined) == 0 {
		return 0
	}
	sort.Slice(combined, func(left, right int) bool {
		return combined[left] < combined[right]
	})
	index := (len(combined)*99+99)/100 - 1
	return combined[index]
}

func startRequestedGC() (<-chan struct{}, uint32) {
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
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

func runAutomatic(allocatorText, liveSet string) (observation, bool) {
	allocators := parseAllocators(allocatorText)
	liveCount := automaticLiveCount(liveSet)
	if allocators == 0 || liveCount == 0 {
		return observation{}, false
	}
	oldGCPercent := debug.SetGCPercent(100)
	defer debug.SetGCPercent(oldGCPercent)
	runtime.GC()

	roots := make([]*payload, liveCount+allocators*sinkSlotsPerAllocator)
	for index := 0; index < liveCount; index++ {
		roots[index] = newPayload(uint64(index + 1))
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	latencies := make([][]uint64, allocators)
	var checksum atomic.Uint64
	started := time.Now()
	var workers sync.WaitGroup
	workers.Add(allocators)
	for worker := 0; worker < allocators; worker++ {
		go func(worker int) {
			defer workers.Done()
			localChecksum := uint64(0)
			localLatencies := make([]uint64, 0, automaticOperationsPerAllocator)
			for operation := 0; operation < automaticOperationsPerAllocator; operation++ {
				value := uint64(1000000 + worker*automaticOperationsPerAllocator + operation)
				operationStarted := time.Now()
				valueObject := newPayload(value)
				roots[liveCount+worker*sinkSlotsPerAllocator+
					operation%sinkSlotsPerAllocator] = valueObject
				localLatencies = append(localLatencies, uint64(time.Since(operationStarted)))
				localChecksum += value
			}
			latencies[worker] = localLatencies
			checksum.Add(localChecksum)
		}(worker)
	}
	workers.Wait()
	mutatorWall := uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	collections := uint64(after.NumGC - before.NumGC)
	if collections == 0 {
		return observation{}, false
	}
	for index := 0; index < liveCount; index++ {
		if !validPayload(roots[index], uint64(index+1)) {
			return observation{}, false
		}
	}
	runtime.GC()
	for index := 0; index < liveCount; index++ {
		if !validPayload(roots[index], uint64(index+1)) {
			return observation{}, false
		}
	}
	var rootStats runtime.MemStats
	runtime.ReadMemStats(&rootStats)
	runtime.KeepAlive(roots)
	clear(roots)
	roots = nil
	runtime.GC()
	var cleanup runtime.MemStats
	runtime.ReadMemStats(&cleanup)
	return observation{
		Checksum: checksum.Load(), Completed: uint64(allocators * automaticOperationsPerAllocator),
		MutatorWallNS: mutatorWall, Allocations: after.Mallocs - before.Mallocs,
		CollectionCount: collections, ConcurrentCycles: collections,
		AssistCount: 0, AssistTimeNS: 0, PauseP99NS: pauseP99(latencies),
		LiveObjectsAtRootCheck: rootStats.HeapObjects,
		LiveBytesAfterCleanup:  cleanup.HeapAlloc, RootOracle: true,
		PhaseConfirmed: true, AssistConfirmed: false,
	}, true
}

func runConcurrentMutation(allocatorText, liveSet, mutation string) (observation, bool) {
	allocators := parseAllocators(allocatorText)
	liveCount := mutationLiveCount(liveSet)
	if (allocators != 1 && allocators != 4) || liveCount == 0 ||
		(mutation != "pointer-replace" && mutation != "map-write" &&
			mutation != "slice-write") {
		return observation{}, false
	}
	oldGCPercent := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGCPercent)
	runtime.GC()
	slotsPerAllocator := liveCount / allocators
	if slotsPerAllocator == 0 {
		slotsPerAllocator = 1
	}
	totalSlots := slotsPerAllocator * allocators
	owners := make([]*mutationNode, 0)
	slices := make([][]*mutationNode, 0)
	maps := make([]map[uint64]*mutationNode, 0)
	if mutation == "pointer-replace" {
		owners = make([]*mutationNode, totalSlots)
		for index := range owners {
			owners[index] = newMutationNode(uint64(index + 1))
			owners[index].next = newMutationNode(uint64(100000 + index))
		}
	} else if mutation == "slice-write" {
		slices = make([][]*mutationNode, allocators)
		for worker := range slices {
			slices[worker] = make([]*mutationNode, slotsPerAllocator)
			for slot := range slices[worker] {
				slices[worker][slot] = newMutationNode(
					uint64(100000 + worker*slotsPerAllocator + slot))
			}
		}
	} else {
		maps = make([]map[uint64]*mutationNode, allocators)
		for worker := range maps {
			maps[worker] = make(map[uint64]*mutationNode, slotsPerAllocator)
			for slot := 0; slot < slotsPerAllocator; slot++ {
				maps[worker][uint64(slot)] = newMutationNode(
					uint64(100000 + worker*slotsPerAllocator + slot))
			}
		}
	}

	expected := make([]uint64, totalSlots)
	latencies := make([][]uint64, allocators)
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	done, gcBefore := startRequestedGC()
	var checksum atomic.Uint64
	started := time.Now()
	var workers sync.WaitGroup
	workers.Add(allocators)
	for worker := 0; worker < allocators; worker++ {
		go func(worker int) {
			defer workers.Done()
			localChecksum := uint64(0)
			localLatencies := make([]uint64, 0, mutationOperationsPerAllocator)
			for operation := 0; operation < mutationOperationsPerAllocator; operation++ {
				slot := operation % slotsPerAllocator
				globalSlot := worker*slotsPerAllocator + slot
				value := uint64(2000000 + worker*mutationOperationsPerAllocator + operation)
				operationStarted := time.Now()
				valueObject := newMutationNode(value)
				switch mutation {
				case "pointer-replace":
					owners[globalSlot].next = valueObject
				case "slice-write":
					slices[worker][slot] = valueObject
				case "map-write":
					maps[worker][uint64(slot)] = valueObject
				}
				localLatencies = append(localLatencies, uint64(time.Since(operationStarted)))
				expected[globalSlot] = value
				localChecksum += value
			}
			latencies[worker] = localLatencies
			checksum.Add(localChecksum)
		}(worker)
	}
	workers.Wait()
	<-done
	mutatorWall := uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	collections := uint64(after.NumGC - gcBefore)
	if collections == 0 {
		return observation{}, false
	}
	validate := func() bool {
		for worker := 0; worker < allocators; worker++ {
			for slot := 0; slot < slotsPerAllocator; slot++ {
				globalSlot := worker*slotsPerAllocator + slot
				var observed *mutationNode
				switch mutation {
				case "pointer-replace":
					observed = owners[globalSlot].next
				case "slice-write":
					observed = slices[worker][slot]
				case "map-write":
					observed = maps[worker][uint64(slot)]
				}
				if !validMutationNode(observed, expected[globalSlot]) {
					return false
				}
			}
		}
		return true
	}
	if !validate() {
		return observation{}, false
	}
	runtime.GC()
	if !validate() {
		return observation{}, false
	}
	var rootStats runtime.MemStats
	runtime.ReadMemStats(&rootStats)
	runtime.KeepAlive(owners)
	runtime.KeepAlive(slices)
	runtime.KeepAlive(maps)
	owners = nil
	slices = nil
	maps = nil
	runtime.GC()
	var cleanup runtime.MemStats
	runtime.ReadMemStats(&cleanup)
	return observation{
		Checksum: checksum.Load(), Completed: uint64(allocators * mutationOperationsPerAllocator),
		MutatorWallNS: mutatorWall, Allocations: after.Mallocs - before.Mallocs,
		CollectionCount: collections, ConcurrentCycles: collections,
		AssistCount: 0, AssistTimeNS: 0, PauseP99NS: pauseP99(latencies),
		LiveObjectsAtRootCheck: rootStats.HeapObjects,
		LiveBytesAfterCleanup:  cleanup.HeapAlloc, RootOracle: true,
		PhaseConfirmed: false, AssistConfirmed: false,
	}, true
}

func runAssistPressure(allocatorText, pressure string) (observation, bool) {
	allocators := parseAllocators(allocatorText)
	if (allocators != 1 && allocators != 4) ||
		(pressure != "medium" && pressure != "high") {
		return observation{}, false
	}
	chainNodes := 256
	gcPercent := 100
	if pressure == "high" {
		chainNodes = 1024
		gcPercent = 25
	}
	oldGCPercent := debug.SetGCPercent(gcPercent)
	defer debug.SetGCPercent(oldGCPercent)
	runtime.GC()
	var head *assistNode
	for index := 0; index < chainNodes; index++ {
		node := newAssistNode(uint64(index + 1))
		node.next = head
		head = node
	}
	sinks := make([]*assistNode, allocators*sinkSlotsPerAllocator)
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	latencies := make([][]uint64, allocators)
	var checksum atomic.Uint64
	started := time.Now()
	var workers sync.WaitGroup
	workers.Add(allocators)
	for worker := 0; worker < allocators; worker++ {
		go func(worker int) {
			defer workers.Done()
			localChecksum := uint64(0)
			localLatencies := make([]uint64, 0, assistOperationsPerAllocator)
			for operation := 0; operation < assistOperationsPerAllocator; operation++ {
				value := uint64(3000000 + worker*assistOperationsPerAllocator + operation)
				operationStarted := time.Now()
				node := newAssistNode(value)
				sinks[worker*sinkSlotsPerAllocator+operation%sinkSlotsPerAllocator] = node
				localLatencies = append(localLatencies, uint64(time.Since(operationStarted)))
				localChecksum += value
			}
			latencies[worker] = localLatencies
			checksum.Add(localChecksum)
		}(worker)
	}
	workers.Wait()
	mutatorWall := uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	collections := uint64(after.NumGC - before.NumGC)
	if collections == 0 {
		return observation{}, false
	}
	cursor := head
	for visited := 0; visited < chainNodes; visited++ {
		expected := uint64(chainNodes - visited)
		if !validAssistNode(cursor, expected) {
			return observation{}, false
		}
		cursor = cursor.next
	}
	if cursor != nil {
		return observation{}, false
	}
	runtime.GC()
	cursor = head
	for visited := 0; visited < chainNodes; visited++ {
		expected := uint64(chainNodes - visited)
		if !validAssistNode(cursor, expected) {
			return observation{}, false
		}
		cursor = cursor.next
	}
	var rootStats runtime.MemStats
	runtime.ReadMemStats(&rootStats)
	runtime.KeepAlive(head)
	runtime.KeepAlive(sinks)
	head = nil
	sinks = nil
	runtime.GC()
	var cleanup runtime.MemStats
	runtime.ReadMemStats(&cleanup)
	return observation{
		Checksum: checksum.Load(), Completed: uint64(allocators * assistOperationsPerAllocator),
		MutatorWallNS: mutatorWall, Allocations: after.Mallocs - before.Mallocs,
		CollectionCount: collections, ConcurrentCycles: collections,
		AssistCount: 0, AssistTimeNS: 0, PauseP99NS: pauseP99(latencies),
		LiveObjectsAtRootCheck: rootStats.HeapObjects,
		LiveBytesAfterCleanup:  cleanup.HeapAlloc, RootOracle: true,
		PhaseConfirmed: false, AssistConfirmed: false,
	}, true
}

func main() {
	var result observation
	var ok bool
	if len(os.Args) == 4 && os.Args[1] == "automatic-gc" {
		result, ok = runAutomatic(os.Args[2], os.Args[3])
	} else if len(os.Args) == 5 && os.Args[1] == "concurrent-gc-mutation" {
		result, ok = runConcurrentMutation(os.Args[2], os.Args[3], os.Args[4])
	} else if len(os.Args) == 4 && os.Args[1] == "gc-assist-pressure" {
		result, ok = runAssistPressure(os.Args[2], os.Args[3])
	} else {
		os.Exit(2)
	}
	if !ok || json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
