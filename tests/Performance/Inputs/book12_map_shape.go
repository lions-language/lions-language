// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	lookupOperations    = 65536
	collisionOperations = 8192
	transitionReplicas  = 256
	deleteReplicas      = 1024
)

type result struct {
	Checksum              uint64 `json:"checksum"`
	Completed             uint64 `json:"completed"`
	DurationNS            uint64 `json:"duration_ns"`
	Allocations           uint64 `json:"allocations"`
	GrowCount             uint64 `json:"grow_count"`
	ProbeCount            uint64 `json:"probe_count"`
	MaximumProbeLength    uint64 `json:"maximum_probe_length"`
	HashBytes             uint64 `json:"hash_bytes"`
	BytesCopied           uint64 `json:"bytes_copied"`
	LiveBytesAfterCleanup uint64 `json:"live_bytes_after_cleanup"`
	LookupOracle          bool   `json:"lookup_oracle"`
	DeleteOracle          bool   `json:"delete_oracle"`
	GrowConfirmed         bool   `json:"grow_confirmed"`
	ProbeConfirmed        bool   `json:"probe_confirmed"`
}

func parseSize(text string) (int, bool) {
	value, error := strconv.Atoi(text)
	if error != nil || (value != 0 && value != 1 && value != 8 && value != 9 &&
		value != 64 && value != 1024) {
		return 0, false
	}
	return value, true
}

func finish(value result) (result, bool) {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	value.LiveBytesAfterCleanup = stats.HeapAlloc
	value.LookupOracle = true
	value.DeleteOracle = true
	value.GrowConfirmed = false
	value.ProbeConfirmed = false
	return value, value.Completed > 0 && value.DurationNS > 0
}

func runIntCardinality(sizeText, operation string) (result, bool) {
	size, valid := parseSize(sizeText)
	if !valid || (operation != "hit" && operation != "miss" && operation != "churn") {
		return result{}, false
	}
	values := make(map[uint64]uint64, size)
	for index := 0; index < size; index++ {
		values[uint64(index)] = uint64(index*3 + 7)
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	value := result{}
	started := time.Now()
	if operation == "churn" {
		for turn := 0; turn < lookupOperations; turn++ {
			key := uint64(0)
			if size != 0 {
				key = uint64(turn % size)
			}
			stored := key*5 + 11
			delete(values, key)
			values[key] = stored
			value.Checksum += stored + uint64(len(values))
		}
		value.Completed = lookupOperations * 2
		value.HashBytes = value.Completed * 8
		value.BytesCopied = lookupOperations * 16
	} else {
		for turn := 0; turn < lookupOperations; turn++ {
			expected := operation == "hit" && size != 0
			key := uint64(size + turn)
			if expected {
				key = uint64(turn % size)
			}
			stored, found := values[key]
			if found != expected {
				return result{}, false
			}
			if found {
				value.Checksum += stored + 1
			} else {
				value.Checksum++
			}
		}
		value.Completed = lookupOperations
		value.HashBytes = value.Completed * 8
		value.BytesCopied = value.Completed * 8
	}
	value.DurationNS = uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.Allocations = after.Mallocs - before.Mallocs
	expectedSize := size
	if size == 0 && operation == "churn" {
		expectedSize = 1
	}
	if len(values) != expectedSize {
		return result{}, false
	}
	values = nil
	return finish(value)
}

func parseTransition(transition string) (int, int, bool) {
	switch transition {
	case "7-to-8":
		return 7, 8, true
	case "8-to-9":
		return 8, 9, true
	case "15-to-16":
		return 15, 16, true
	case "16-to-17":
		return 16, 17, true
	case "63-to-64":
		return 63, 64, true
	case "64-to-65":
		return 64, 65, true
	default:
		return 0, 0, false
	}
}

func runGrowThreshold(transition string) (result, bool) {
	beforeSize, afterSize, valid := parseTransition(transition)
	if !valid {
		return result{}, false
	}
	maps := make([]map[uint64]uint64, transitionReplicas)
	for replica := range maps {
		maps[replica] = make(map[uint64]uint64, beforeSize)
		for index := 0; index < beforeSize; index++ {
			maps[replica][uint64(index)] = uint64(index*3 + 7)
		}
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	started := time.Now()
	for _, values := range maps {
		values[uint64(beforeSize)] = uint64(beforeSize*3 + 7)
	}
	duration := uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value := result{
		Completed: transitionReplicas, DurationNS: duration,
		Allocations: after.Mallocs - before.Mallocs,
		HashBytes:   transitionReplicas * 8, BytesCopied: transitionReplicas * 16,
	}
	for _, values := range maps {
		if len(values) != afterSize {
			return result{}, false
		}
		value.Checksum += uint64(len(values))
	}
	maps = nil
	return finish(value)
}

func stringKey(shape string, index int) string {
	suffix := fmt.Sprintf("%08d", index)
	switch shape {
	case "short":
		return "k" + suffix
	case "long":
		return strings.Repeat(string(rune('a'+index%26)), 120) + suffix
	default:
		return strings.Repeat("x", 120) + suffix
	}
}

func runStringShape(sizeText, shape string) (result, bool) {
	size, valid := parseSize(sizeText)
	if !valid || (size != 8 && size != 64 && size != 1024) ||
		(shape != "short" && shape != "long" && shape != "shared-prefix") {
		return result{}, false
	}
	keys := make([]string, size)
	values := make(map[string]uint64, size)
	for index := range keys {
		keys[index] = stringKey(shape, index)
		values[keys[index]] = uint64(index*13 + 9)
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	value := result{}
	started := time.Now()
	for turn := 0; turn < lookupOperations; turn++ {
		index := turn % size
		stored, found := values[keys[index]]
		if !found || stored != uint64(index*13+9) {
			return result{}, false
		}
		value.Checksum += stored + 1
		value.HashBytes += uint64(len(keys[index]))
	}
	value.DurationNS = uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.Completed = lookupOperations
	value.Allocations = after.Mallocs - before.Mallocs
	value.BytesCopied = lookupOperations * 8
	values = nil
	keys = nil
	return finish(value)
}

func floatKey(shape string) float64 {
	if shape == "negative-zero" {
		return math.Copysign(0, -1)
	}
	if shape == "nan" {
		return math.NaN()
	}
	return 0
}

func oppositeZero(shape string, value float64) float64 {
	if shape == "positive-zero" {
		return math.Copysign(0, -1)
	}
	if shape == "negative-zero" {
		return 0
	}
	return value
}

func runFloatSemantics(shape, operation string) (result, bool) {
	if (shape != "positive-zero" && shape != "negative-zero" && shape != "nan") ||
		(operation != "lookup" && operation != "delete") {
		return result{}, false
	}
	inserted := floatKey(shape)
	query := oppositeZero(shape, inserted)
	value := result{}
	if operation == "lookup" {
		values := map[float64]uint64{inserted: 71}
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		for turn := 0; turn < lookupOperations; turn++ {
			stored, found := values[query]
			expected := shape != "nan"
			if found != expected || (found && stored != 71) {
				return result{}, false
			}
			if found {
				value.Checksum += stored + 1
			} else {
				value.Checksum++
			}
		}
		value.DurationNS = uint64(time.Since(started))
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		value.Completed = lookupOperations
		value.Allocations = after.Mallocs - before.Mallocs
		values = nil
	} else {
		maps := make([]map[float64]uint64, deleteReplicas)
		for index := range maps {
			maps[index] = map[float64]uint64{inserted: 71}
		}
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		for _, values := range maps {
			delete(values, query)
		}
		value.DurationNS = uint64(time.Since(started))
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		value.Completed = deleteReplicas
		value.Allocations = after.Mallocs - before.Mallocs
		expected := 0
		if shape == "nan" {
			expected = 1
		}
		for _, values := range maps {
			if len(values) != expected {
				return result{}, false
			}
			value.Checksum += uint64(len(values) + 1)
		}
		maps = nil
	}
	value.HashBytes = value.Completed * 8
	value.BytesCopied = value.Completed * 8
	return finish(value)
}

type paddedKey struct {
	tag   uint8
	value uint64
}

type wide struct {
	words [8]uint64
}

func makeWide(index int, multiplier, offset uint64) wide {
	value := wide{}
	for word := range value.words {
		value.words[word] = uint64(index)*multiplier + uint64(word) + offset
	}
	return value
}

func runWide(sizeText, shape string) (result, bool) {
	size, valid := parseSize(sizeText)
	if !valid || (size != 8 && size != 64) ||
		(shape != "padded-key" && shape != "wide-key" &&
			shape != "wide-value" && shape != "wide-key-value") {
		return result{}, false
	}
	wideValue := shape == "wide-value" || shape == "wide-key-value"
	value := result{}
	var before runtime.MemStats
	if shape == "padded-key" {
		values := make(map[paddedKey]uint64, size)
		keys := make([]paddedKey, size)
		for index := range keys {
			keys[index] = paddedKey{tag: uint8(index % 251), value: uint64(index*17 + 3)}
			values[keys[index]] = uint64(index*19 + 5)
		}
		runtime.ReadMemStats(&before)
		started := time.Now()
		for turn := 0; turn < lookupOperations; turn++ {
			index := turn % size
			stored, found := values[keys[index]]
			if !found || stored != uint64(index*19+5) {
				return result{}, false
			}
			value.Checksum += stored
		}
		value.DurationNS = uint64(time.Since(started))
		value.HashBytes = lookupOperations * 16
		value.BytesCopied = lookupOperations * 24
		values = nil
		keys = nil
	} else if shape == "wide-key" {
		values := make(map[wide]uint64, size)
		keys := make([]wide, size)
		for index := range keys {
			keys[index] = makeWide(index, 17, 3)
			values[keys[index]] = uint64(index*19 + 5)
		}
		runtime.ReadMemStats(&before)
		started := time.Now()
		for turn := 0; turn < lookupOperations; turn++ {
			index := turn % size
			stored, found := values[keys[index]]
			if !found || stored != uint64(index*19+5) {
				return result{}, false
			}
			value.Checksum += stored
		}
		value.DurationNS = uint64(time.Since(started))
		value.HashBytes = lookupOperations * 64
		value.BytesCopied = lookupOperations * 72
		values = nil
		keys = nil
	} else if wideValue && shape == "wide-value" {
		values := make(map[uint64]wide, size)
		for index := 0; index < size; index++ {
			values[uint64(index)] = makeWide(index, 19, 5)
		}
		runtime.ReadMemStats(&before)
		started := time.Now()
		for turn := 0; turn < lookupOperations; turn++ {
			index := turn % size
			stored, found := values[uint64(index)]
			if !found || stored != makeWide(index, 19, 5) {
				return result{}, false
			}
			value.Checksum += stored.words[0] + stored.words[7]
		}
		value.DurationNS = uint64(time.Since(started))
		value.HashBytes = lookupOperations * 8
		value.BytesCopied = lookupOperations * 72
		values = nil
	} else {
		values := make(map[wide]wide, size)
		keys := make([]wide, size)
		for index := range keys {
			keys[index] = makeWide(index, 17, 3)
			values[keys[index]] = makeWide(index, 19, 5)
		}
		runtime.ReadMemStats(&before)
		started := time.Now()
		for turn := 0; turn < lookupOperations; turn++ {
			index := turn % size
			stored, found := values[keys[index]]
			if !found || stored != makeWide(index, 19, 5) {
				return result{}, false
			}
			value.Checksum += stored.words[0] + stored.words[7]
		}
		value.DurationNS = uint64(time.Since(started))
		value.HashBytes = lookupOperations * 64
		value.BytesCopied = lookupOperations * 128
		values = nil
		keys = nil
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.Completed = lookupOperations
	value.Allocations = after.Mallocs - before.Mallocs
	return finish(value)
}

func interfaceKey(shape string, index int) any {
	if shape == "polymorphic" && index%2 != 0 {
		return uint64(index)
	}
	return int64(index)
}

func runInterface(sizeText, shape string) (result, bool) {
	size, valid := parseSize(sizeText)
	if !valid || (size != 64 && size != 1024) ||
		(shape != "monomorphic" && shape != "polymorphic") {
		return result{}, false
	}
	values := make(map[any]uint64, size)
	for index := 0; index < size; index++ {
		values[interfaceKey(shape, index)] = uint64(index*23 + 7)
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	value := result{}
	started := time.Now()
	for turn := 0; turn < lookupOperations; turn++ {
		index := turn % size
		stored, found := values[interfaceKey(shape, index)]
		if !found || stored != uint64(index*23+7) {
			return result{}, false
		}
		value.Checksum += stored
	}
	value.DurationNS = uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.Completed = lookupOperations
	value.Allocations = after.Mallocs - before.Mallocs
	value.HashBytes = lookupOperations * 16
	value.BytesCopied = lookupOperations * 8
	values = nil
	return finish(value)
}

func runCollision(sizeText, collision string) (result, bool) {
	size, valid := parseSize(sizeText)
	if !valid || (size != 64 && size != 1024) ||
		(collision != "low" && collision != "high") {
		return result{}, false
	}
	values := make(map[uint64]uint64, size)
	for index := 0; index < size; index++ {
		key := uint64(index)
		if collision == "high" {
			key <<= 32
		}
		values[key] = uint64(index*29 + 3)
	}
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	value := result{}
	started := time.Now()
	for turn := 0; turn < collisionOperations; turn++ {
		index := turn % size
		key := uint64(index)
		if collision == "high" {
			key <<= 32
		}
		stored, found := values[key]
		if !found || stored != uint64(index*29+3) {
			return result{}, false
		}
		value.Checksum += stored
	}
	value.DurationNS = uint64(time.Since(started))
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	value.Completed = collisionOperations
	value.Allocations = after.Mallocs - before.Mallocs
	value.HashBytes = collisionOperations * 8
	value.BytesCopied = collisionOperations * 8
	values = nil
	return finish(value)
}

func main() {
	var value result
	var ok bool
	if len(os.Args) == 4 && os.Args[1] == "map-int-cardinality" {
		value, ok = runIntCardinality(os.Args[2], os.Args[3])
	} else if len(os.Args) == 3 && os.Args[1] == "map-grow-threshold" {
		value, ok = runGrowThreshold(os.Args[2])
	} else if len(os.Args) == 4 && os.Args[1] == "map-string-shape" {
		value, ok = runStringShape(os.Args[2], os.Args[3])
	} else if len(os.Args) == 4 && os.Args[1] == "map-float-semantics" {
		value, ok = runFloatSemantics(os.Args[2], os.Args[3])
	} else if len(os.Args) == 4 && os.Args[1] == "map-wide-key-value" {
		value, ok = runWide(os.Args[2], os.Args[3])
	} else if len(os.Args) == 4 && os.Args[1] == "map-interface-polymorphism" {
		value, ok = runInterface(os.Args[2], os.Args[3])
	} else if len(os.Args) == 4 && os.Args[1] == "map-collision-corpus" {
		value, ok = runCollision(os.Args[2], os.Args[3])
	} else {
		os.Exit(2)
	}
	if !ok || json.NewEncoder(os.Stdout).Encode(value) != nil {
		os.Exit(1)
	}
}
