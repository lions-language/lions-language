// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"
)

//go:embed physical.bin
var embeddedPhysical []byte

//go:embed semantic.bin
var embeddedSemantic []byte

type moduleRecord struct {
	name string
	root [1]uintptr
}

func elapsed(started time.Time) uint64 {
	return uint64(time.Since(started).Nanoseconds())
}

func parseMetadata(physical, semantic []byte) ([]uint64, bool) {
	if len(physical) < 40 || physical[0] != 3 || physical[1] != 0 ||
		binary.LittleEndian.Uint16(physical[2:4]) != 0 ||
		binary.LittleEndian.Uint32(physical[4:8]) != 1 ||
		binary.LittleEndian.Uint32(physical[8:12]) != 0 {
		return nil, false
	}
	sites := binary.LittleEndian.Uint32(physical[12:16])
	if binary.LittleEndian.Uint64(physical[32:40]) != uint64(sites) ||
		len(physical) != 40+64*int(sites) || len(semantic) != 24+64*int(sites) {
		return nil, false
	}
	if binary.LittleEndian.Uint64(semantic[0:8]) != 0x4c494f4e53474337 ||
		binary.LittleEndian.Uint32(semantic[8:12]) != 0 ||
		binary.LittleEndian.Uint16(semantic[12:14]) != 24 ||
		binary.LittleEndian.Uint16(semantic[14:16]) != 32 ||
		binary.LittleEndian.Uint32(semantic[16:20]) != sites ||
		binary.LittleEndian.Uint32(semantic[20:24]) != sites*2 {
		return nil, false
	}
	ids := make([]uint64, sites)
	for index := range ids {
		ids[index] = binary.LittleEndian.Uint64(physical[40+64*index:])
	}
	return ids, true
}

func main() {
	embedded := len(os.Args) == 4 && os.Args[1] == "startup-phases"
	external := len(os.Args) == 6 && os.Args[3] == "startup-phases"
	if !embedded && !external {
		os.Exit(2)
	}
	workloadIndex, modulesIndex := 2, 3
	if external {
		workloadIndex, modulesIndex = 4, 5
	}
	workload := os.Args[workloadIndex]
	modules, errorValue := strconv.Atoi(os.Args[modulesIndex])
	if errorValue != nil || (workload != "minimal" && workload != "correctness") ||
		(modules != 1 && modules != 16 && modules != 128) {
		os.Exit(2)
	}

	var physical, semantic []byte
	acquireStarted := time.Now()
	if embedded {
		physical, semantic = embeddedPhysical, embeddedSemantic
	} else {
		var readError error
		physical, readError = os.ReadFile(os.Args[1])
		if readError == nil {
			semantic, readError = os.ReadFile(os.Args[2])
		}
		if readError != nil {
			os.Exit(3)
		}
	}
	metadataAcquire := elapsed(acquireStarted)
	parseStarted := time.Now()
	ids, valid := parseMetadata(physical, semantic)
	if !valid {
		os.Exit(4)
	}
	metadataParse := elapsed(parseStarted)
	correlateStarted := time.Now()
	for index, id := range ids {
		semanticID := binary.LittleEndian.Uint64(semantic[24+32*index:])
		if id != semanticID {
			os.Exit(5)
		}
	}
	metadataCorrelate := elapsed(correlateStarted)
	patchStarted := time.Now()
	functionAddress := uintptr(1)
	if functionAddress == 0 {
		os.Exit(5)
	}
	addressPatch := elapsed(patchStarted)
	registerStarted := time.Now()
	registered := make([]moduleRecord, modules)
	for index := range registered {
		registered[index].name = fmt.Sprintf("book12.mx07.module.%d", index)
	}
	moduleRegister := elapsed(registerStarted)

	checksum := uint64(len(ids))*131 + uint64(modules)*17 +
		uint64(len(physical)) + uint64(len(semantic))
	workloadStarted := time.Now()
	if workload == "correctness" {
		for index := 0; index < 64; index++ {
			allocation := make([]byte, 512)
			checksum += uint64(allocation[index%64])
		}
	}
	workloadPhase := elapsed(workloadStarted)
	cleanupStarted := time.Now()
	runtime.KeepAlive(registered)
	runtime.GC()
	cleanup := elapsed(cleanupStarted)
	mode := "external"
	if embedded {
		mode = "embedded"
	}
	fmt.Printf("MX07 checksum=%d sites=%d modules=%d workload=%s mode=%s "+
		"physical-bytes=%d semantic-bytes=%d\n", checksum, len(ids), modules,
		workload, mode, len(physical), len(semantic))
	fmt.Printf("STARTUP_PHASE runtime-init-ns=0 metadata-acquire-ns=%d "+
		"metadata-parse-ns=%d metadata-correlate-ns=%d address-patch-ns=%d "+
		"module-register-ns=%d workload-ns=%d cleanup-ns=%d\n",
		metadataAcquire, metadataParse, metadataCorrelate, addressPatch,
		moduleRegister, workloadPhase, cleanup)
}
