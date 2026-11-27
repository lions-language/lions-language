// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	Checksum            uint64   `json:"checksum"`
	Completed           uint64   `json:"completed"`
	ActivationsByWorker []uint64 `json:"activations_by_worker"`
	GlobalEnqueues      uint64   `json:"global_enqueues"`
	LocalEnqueues       uint64   `json:"local_enqueues"`
	OverflowBatches     uint64   `json:"overflow_batches"`
	RunnextEnqueues     uint64   `json:"runnext_enqueues"`
	StolenGoroutines    uint64   `json:"stolen_goroutines"`
}

type payload64 struct {
	Value   uint64
	Padding [7]uint64
}

func mix(value uint64) uint64 {
	for turn := uint64(0); turn < 64; turn++ {
		value ^= value >> 12
		value ^= value << 25
		value ^= value >> 27
		value *= 0x2545f4914f6cdd1d
		value += turn * 0x9e3779b97f4a7c15
	}
	return value
}

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	if os.Args[1] == "channel-close-race" {
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		runChannelCloseRace()
		return
	}
	if os.Args[1] == "select-width-readiness" {
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		runSelectWidth()
		return
	}
	if os.Args[1] == "timer-lifecycle" {
		if len(os.Args) != 4 {
			os.Exit(2)
		}
		runTimerLifecycle()
		return
	}
	if len(os.Args) != 5 {
		os.Exit(2)
	}
	if os.Args[1] == "channel-topology" {
		runChannelTopology()
		return
	}
	if os.Args[1] == "channel-blocked-queues" {
		runChannelBlocked()
		return
	}
	if os.Args[1] != "scheduler-scaling" {
		os.Exit(2)
	}
	p64, pErr := strconv.ParseUint(os.Args[2], 10, 32)
	g, gErr := strconv.ParseUint(os.Args[3], 10, 64)
	mode := os.Args[4]
	if pErr != nil || gErr != nil || p64 == 0 || p64 > 64 || g == 0 {
		os.Exit(2)
	}
	valid := map[string]bool{
		"yield": true, "runnext-yield": true, "short-compute": true,
		"local-spawn": true, "global-overflow": true,
		"cross-p-ready": true, "steal-heavy": true,
	}
	if !valid[mode] {
		os.Exit(2)
	}
	p := int(p64)
	runtime.GOMAXPROCS(p)
	var checksum uint64
	var completed uint64
	seed := func(index uint64) uint64 { return 0xb012000000000001 + index }
	run := func(index uint64) {
		if mode == "yield" || mode == "runnext-yield" {
			for turn := 0; turn < 4; turn++ {
				runtime.Gosched()
			}
		}
		atomic.AddUint64(&checksum, mix(seed(index)))
		atomic.AddUint64(&completed, 1)
	}

	if mode == "local-spawn" {
		var parents sync.WaitGroup
		var children sync.WaitGroup
		children.Add(int(g))
		parents.Add(p)
		for parent := 0; parent < p; parent++ {
			parent := parent
			go func() {
				defer parents.Done()
				begin := g * uint64(parent) / uint64(p)
				end := g * uint64(parent+1) / uint64(p)
				for index := begin; index < end; index++ {
					index := index
					go func() { defer children.Done(); run(index) }()
				}
				atomic.AddUint64(&completed, 1)
			}()
		}
		parents.Wait()
		children.Wait()
	} else if mode == "cross-p-ready" {
		gates := make([]chan struct{}, int(g))
		var ready sync.WaitGroup
		var done sync.WaitGroup
		ready.Add(int(g))
		done.Add(int(g))
		for index := uint64(0); index < g; index++ {
			index := index
			gates[index] = make(chan struct{})
			go func() {
				defer done.Done()
				ready.Done()
				<-gates[index]
				run(index)
			}()
		}
		ready.Wait()
		for _, gate := range gates {
			close(gate)
		}
		done.Wait()
	} else {
		var done sync.WaitGroup
		done.Add(int(g))
		for index := uint64(0); index < g; index++ {
			index := index
			go func() { defer done.Done(); run(index) }()
		}
		done.Wait()
	}

	observed := result{Checksum: checksum, Completed: completed, ActivationsByWorker: []uint64{}}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}

func runChannelTopology() {
	type topology struct {
		producers int
		consumers int
	}
	topologies := map[string]topology{
		"1x1": {1, 1}, "4x4": {4, 4}, "8x8": {8, 8},
		"1x8": {1, 8}, "8x1": {8, 1},
	}
	selected, topologyOK := topologies[os.Args[2]]
	capacity64, capacityErr := strconv.ParseUint(os.Args[3], 10, 32)
	payload := os.Args[4]
	if !topologyOK || capacityErr != nil || capacity64 > 65536 ||
		(payload != "scalar-8" && payload != "struct-64" && payload != "pointer") {
		os.Exit(2)
	}
	producers := selected.producers
	consumers := selected.consumers
	runtime.GOMAXPROCS(minInt(8, producers+consumers))
	const totalMessages = 65536
	var checksum uint64
	var completed uint64
	var remaining int64 = int64(producers)
	var goroutines sync.WaitGroup
	goroutines.Add(producers + consumers)

	sumAndFinish := func(local uint64) {
		atomic.AddUint64(&checksum, local)
		atomic.AddUint64(&completed, 1)
		goroutines.Done()
	}
	if payload == "scalar-8" {
		channel := make(chan uint64, int(capacity64))
		for consumer := 0; consumer < consumers; consumer++ {
			go func() {
				var sum uint64
				for value := range channel {
					sum += value
				}
				sumAndFinish(sum)
			}()
		}
		for producer := 0; producer < producers; producer++ {
			producer := producer
			go func() {
				begin := uint64(producer * totalMessages / producers)
				end := uint64((producer + 1) * totalMessages / producers)
				for index := begin; index < end; index++ {
					channel <- index + 1
				}
				if atomic.AddInt64(&remaining, -1) == 0 {
					close(channel)
				}
				atomic.AddUint64(&completed, 1)
				goroutines.Done()
			}()
		}
	} else if payload == "struct-64" {
		channel := make(chan payload64, int(capacity64))
		for consumer := 0; consumer < consumers; consumer++ {
			go func() {
				var sum uint64
				for value := range channel {
					for slot := uint64(0); slot < 7; slot++ {
						if value.Padding[slot] != value.Value^(slot+1) {
							os.Exit(1)
						}
					}
					sum += value.Value
				}
				sumAndFinish(sum)
			}()
		}
		for producer := 0; producer < producers; producer++ {
			producer := producer
			go func() {
				begin := uint64(producer * totalMessages / producers)
				end := uint64((producer + 1) * totalMessages / producers)
				for index := begin; index < end; index++ {
					value := payload64{Value: index + 1}
					for slot := uint64(0); slot < 7; slot++ {
						value.Padding[slot] = value.Value ^ (slot + 1)
					}
					channel <- value
				}
				if atomic.AddInt64(&remaining, -1) == 0 {
					close(channel)
				}
				atomic.AddUint64(&completed, 1)
				goroutines.Done()
			}()
		}
	} else {
		values := make([]uint64, totalMessages)
		for index := range values {
			values[index] = uint64(index + 1)
		}
		channel := make(chan *uint64, int(capacity64))
		for consumer := 0; consumer < consumers; consumer++ {
			go func() {
				var sum uint64
				for value := range channel {
					sum += *value
				}
				sumAndFinish(sum)
			}()
		}
		for producer := 0; producer < producers; producer++ {
			producer := producer
			go func() {
				begin := producer * totalMessages / producers
				end := (producer + 1) * totalMessages / producers
				for index := begin; index < end; index++ {
					channel <- &values[index]
				}
				if atomic.AddInt64(&remaining, -1) == 0 {
					close(channel)
				}
				atomic.AddUint64(&completed, 1)
				goroutines.Done()
			}()
		}
	}
	goroutines.Wait()
	observed := result{Checksum: checksum, Completed: completed, ActivationsByWorker: []uint64{}}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func runChannelBlocked() {
	waiter := os.Args[2]
	count, countErr := strconv.Atoi(os.Args[3])
	event := os.Args[4]
	if countErr != nil || (count != 4 && count != 8) ||
		(waiter != "sender" && waiter != "receiver") ||
		(event != "wake" && event != "close") {
		os.Exit(2)
	}
	runtime.GOMAXPROCS(4)
	const totalWaiters = 4096
	cycles := totalWaiters / count
	var checksum uint64
	var completed uint64
	for cycle := 0; cycle < cycles; cycle++ {
		channel := make(chan uint64)
		var ready sync.WaitGroup
		var done sync.WaitGroup
		ready.Add(count)
		done.Add(count)
		begin := cycle * count
		for offset := 0; offset < count; offset++ {
			value := uint64(begin + offset + 1)
			go func() {
				defer done.Done()
				ready.Done()
				if waiter == "receiver" {
					observed, ok := <-channel
					if event == "wake" {
						if !ok {
							os.Exit(1)
						}
						atomic.AddUint64(&checksum, observed)
					} else {
						if ok || observed != 0 {
							os.Exit(1)
						}
						atomic.AddUint64(&checksum, 1)
					}
				} else if event == "wake" {
					channel <- value
				} else {
					func() {
						defer func() {
							if recover() == nil {
								os.Exit(1)
							}
							atomic.AddUint64(&checksum, 1)
						}()
						channel <- value
					}()
				}
				atomic.AddUint64(&completed, 1)
			}()
		}
		ready.Wait()
		for turn := 0; turn < count; turn++ {
			runtime.Gosched()
		}
		if event == "close" {
			close(channel)
		} else if waiter == "receiver" {
			for offset := 0; offset < count; offset++ {
				channel <- uint64(begin + offset + 1)
			}
		} else {
			for offset := 0; offset < count; offset++ {
				checksum += <-channel
			}
		}
		done.Wait()
	}
	observed := result{Checksum: checksum, Completed: completed, ActivationsByWorker: []uint64{}}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}

func runChannelCloseRace() {
	race := os.Args[2]
	capacity, capacityErr := strconv.Atoi(os.Args[3])
	if capacityErr != nil || (capacity != 0 && capacity != 16) ||
		(race != "send-close" && race != "receive-close" && race != "send-receive-close") {
		os.Exit(2)
	}
	runtime.GOMAXPROCS(4)
	const cycles = 4096
	tasksPerCycle := uint64(1)
	if race == "send-receive-close" {
		tasksPerCycle = 2
	}
	var sendOK, sendClosed, receiveValue, receiveClosed uint64
	for cycle := uint64(0); cycle < cycles; cycle++ {
		channel := make(chan uint64, capacity)
		if race == "send-close" {
			outcome := make(chan bool, 1)
			go func(value uint64) {
				succeeded := true
				func() {
					defer func() {
						if recover() != nil {
							succeeded = false
						}
					}()
					channel <- value
				}()
				outcome <- succeeded
			}(cycle + 1)
			close(channel)
			if <-outcome {
				sendOK++
			} else {
				sendClosed++
			}
		} else if race == "receive-close" {
			type receiveResult struct {
				value uint64
				ok    bool
			}
			outcome := make(chan receiveResult, 1)
			go func() { value, ok := <-channel; outcome <- receiveResult{value, ok} }()
			close(channel)
			observed := <-outcome
			if observed.ok || observed.value != 0 {
				fmt.Fprintf(os.Stderr, "invalid receive-close: value=%d ok=%t cycle=%d\n", observed.value, observed.ok, cycle)
				os.Exit(1)
			}
			receiveClosed++
		} else {
			type receiveResult struct {
				value uint64
				ok    bool
			}
			sendOutcome := make(chan bool, 1)
			receiveOutcome := make(chan receiveResult, 1)
			go func(value uint64) {
				succeeded := true
				func() {
					defer func() {
						if recover() != nil {
							succeeded = false
						}
					}()
					channel <- value
				}()
				sendOutcome <- succeeded
			}(cycle + 1)
			go func() { value, ok := <-channel; receiveOutcome <- receiveResult{value, ok} }()
			close(channel)
			sent := <-sendOutcome
			received := <-receiveOutcome
			if sent {
				if !received.ok || received.value != cycle+1 {
					fmt.Fprintf(os.Stderr, "invalid paired-success: sent=%t value=%d ok=%t expected=%d cycle=%d\n", sent, received.value, received.ok, cycle+1, cycle)
					os.Exit(1)
				}
				sendOK++
				receiveValue++
			} else {
				if received.ok || received.value != 0 {
					fmt.Fprintf(os.Stderr, "invalid paired-closed: sent=%t value=%d ok=%t cycle=%d\n", sent, received.value, received.ok, cycle)
					os.Exit(1)
				}
				sendClosed++
				receiveClosed++
			}
		}
	}
	observed := struct {
		result
		Outcomes map[string]uint64 `json:"outcomes"`
	}{
		result:   result{Checksum: cycles * tasksPerCycle, Completed: cycles * tasksPerCycle, ActivationsByWorker: []uint64{}},
		Outcomes: map[string]uint64{"send_ok": sendOK, "send_closed": sendClosed, "receive_value": receiveValue, "receive_closed": receiveClosed},
	}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}

func selectReceive(channels []chan uint64) (int, uint64, bool) {
	switch len(channels) {
	case 2:
		select {
		case value, ok := <-channels[0]:
			return 0, value, ok
		case value, ok := <-channels[1]:
			return 1, value, ok
		}
	case 4:
		select {
		case value, ok := <-channels[0]:
			return 0, value, ok
		case value, ok := <-channels[1]:
			return 1, value, ok
		case value, ok := <-channels[2]:
			return 2, value, ok
		case value, ok := <-channels[3]:
			return 3, value, ok
		}
	case 8:
		select {
		case value, ok := <-channels[0]:
			return 0, value, ok
		case value, ok := <-channels[1]:
			return 1, value, ok
		case value, ok := <-channels[2]:
			return 2, value, ok
		case value, ok := <-channels[3]:
			return 3, value, ok
		case value, ok := <-channels[4]:
			return 4, value, ok
		case value, ok := <-channels[5]:
			return 5, value, ok
		case value, ok := <-channels[6]:
			return 6, value, ok
		case value, ok := <-channels[7]:
			return 7, value, ok
		}
	case 16:
		select {
		case value, ok := <-channels[0]:
			return 0, value, ok
		case value, ok := <-channels[1]:
			return 1, value, ok
		case value, ok := <-channels[2]:
			return 2, value, ok
		case value, ok := <-channels[3]:
			return 3, value, ok
		case value, ok := <-channels[4]:
			return 4, value, ok
		case value, ok := <-channels[5]:
			return 5, value, ok
		case value, ok := <-channels[6]:
			return 6, value, ok
		case value, ok := <-channels[7]:
			return 7, value, ok
		case value, ok := <-channels[8]:
			return 8, value, ok
		case value, ok := <-channels[9]:
			return 9, value, ok
		case value, ok := <-channels[10]:
			return 10, value, ok
		case value, ok := <-channels[11]:
			return 11, value, ok
		case value, ok := <-channels[12]:
			return 12, value, ok
		case value, ok := <-channels[13]:
			return 13, value, ok
		case value, ok := <-channels[14]:
			return 14, value, ok
		case value, ok := <-channels[15]:
			return 15, value, ok
		}
	}
	os.Exit(2)
	return 0, 0, false
}

func runSelectWidth() {
	width, widthErr := strconv.Atoi(os.Args[2])
	readiness := os.Args[3]
	if widthErr != nil || (width != 2 && width != 4 && width != 8 && width != 16) ||
		(readiness != "one-ready" && readiness != "all-ready" && readiness != "mostly-blocked") {
		os.Exit(2)
	}
	runtime.GOMAXPROCS(1)
	iterations := 65536 / width
	if iterations < 1024 {
		iterations = 1024
	}
	channels := make([]chan uint64, width)
	capacity := 1
	if readiness == "mostly-blocked" {
		capacity = 0
	}
	for index := range channels {
		channels[index] = make(chan uint64, capacity)
	}
	selections := make([]uint64, width)
	var checksum uint64
	run := func() {
		for iteration := 0; iteration < iterations; iteration++ {
			target := iteration % width
			if readiness == "one-ready" {
				channels[target] <- uint64(iteration*width + target + 1)
			}
			if readiness == "all-ready" {
				for index := range channels {
					channels[index] <- uint64(iteration*width + index + 1)
				}
			}
			chosen, value, ok := selectReceive(channels)
			if !ok || value != uint64(iteration*width+chosen+1) || (readiness != "all-ready" && chosen != target) {
				os.Exit(1)
			}
			selections[chosen]++
			checksum += value
			if readiness == "all-ready" {
				for index := range channels {
					if index != chosen {
						checksum += <-channels[index]
					}
				}
			}
		}
	}
	if readiness == "mostly-blocked" {
		done := make(chan struct{})
		go func() { run(); close(done) }()
		for iteration := 0; iteration < iterations; iteration++ {
			target := iteration % width
			channels[target] <- uint64(iteration*width + target + 1)
		}
		<-done
	} else {
		run()
	}
	observed := struct {
		result
		Selections []uint64 `json:"selections"`
	}{result: result{Checksum: checksum, Completed: uint64(iterations), ActivationsByWorker: []uint64{}}, Selections: selections}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}

func runTimerLifecycle() {
	p, pErr := strconv.Atoi(os.Args[2])
	operation := os.Args[3]
	if pErr != nil || (p != 1 && p != 4) ||
		(operation != "due" && operation != "cancel" && operation != "reset") {
		os.Exit(2)
	}
	runtime.GOMAXPROCS(p)
	const taskCount = 4096
	var checksum uint64
	var done sync.WaitGroup
	done.Add(taskCount)
	for index := uint64(0); index < taskCount; index++ {
		index := index
		go func() {
			defer done.Done()
			if operation == "due" {
				timer := time.NewTimer(0)
				<-timer.C
			} else if operation == "cancel" {
				timer := time.NewTimer(time.Hour)
				if !timer.Stop() {
					os.Exit(1)
				}
			} else {
				timer := time.NewTimer(time.Hour)
				if !timer.Stop() {
					os.Exit(1)
				}
				timer.Reset(0)
				<-timer.C
			}
			atomic.AddUint64(&checksum, index+1)
		}()
	}
	done.Wait()
	observed := result{Checksum: checksum, Completed: taskCount, ActivationsByWorker: []uint64{}}
	if json.NewEncoder(os.Stdout).Encode(observed) != nil {
		os.Exit(1)
	}
}
