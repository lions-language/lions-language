// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
)

func main() {
	if len(os.Args) != 3 { os.Exit(2) }
	n, err := strconv.ParseUint(os.Args[2], 10, 64)
	if err != nil || n == 0 { os.Exit(2) }
	var checksum uint64
	switch os.Args[1] {
	case "spawn", "yield":
		values := make(chan uint64, n)
		var wg sync.WaitGroup
		for i := uint64(1); i <= n; i++ {
			wg.Add(1)
			go func(value uint64) {
				defer wg.Done()
				if os.Args[1] == "yield" { for j := 0; j < 4; j++ { runtime.Gosched() } }
				values <- value
			}(i)
		}
		wg.Wait(); close(values)
		for value := range values { checksum += value }
	case "channel", "channel0", "channel1", "channel16", "channel64":
		capacity := 16
		if os.Args[1] == "channel0" { capacity = 0 }
		if os.Args[1] == "channel1" { capacity = 1 }
		if os.Args[1] == "channel64" { capacity = 64 }
		values := make(chan uint64, capacity)
		go func() { for i := uint64(1); i <= n; i++ { values <- i }; close(values) }()
		for value := range values { checksum += value }
	case "mutex":
		var mutex sync.Mutex
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); for j := uint64(0); j < n; j++ { mutex.Lock(); checksum++; mutex.Unlock() } }()
		}
		wg.Wait()
	case "select":
		first := make(chan uint64, 1)
		second := make(chan uint64, 1)
		for value := uint64(1); value <= n; value++ {
			if value&1 == 0 { first <- value } else { second <- value }
			select {
			case observed := <-first: checksum += observed
			case observed := <-second: checksum += observed
			}
		}
	case "select-both":
		first := make(chan uint64, 1)
		second := make(chan uint64, 1)
		for value := uint64(1); value <= n; value++ {
			first <- value
			second <- value
			select {
			case observed := <-first:
				checksum += observed
				checksum += <-second
			case observed := <-second:
				checksum += observed
				checksum += <-first
			}
		}
	case "timer":
		timers := make([]*time.Timer, n)
		for index := range timers { timers[index] = time.NewTimer(0) }
		for index, timer := range timers { <-timer.C; checksum += uint64(index + 1) }
	default: os.Exit(2)
	}
	fmt.Println(checksum)
}
