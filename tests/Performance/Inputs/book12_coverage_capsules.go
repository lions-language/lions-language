// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

type Pair struct {
	Left  int
	Right int
}

type Dynamic interface{}

func MapInt(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 7
	}
	checksum := 0
	for i := 0; i < n; i++ {
		checksum += values[i] + 1
	}
	return checksum*10 + len(values)
}

func MapMiss(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 7
	}
	checksum := 0
	for i := 0; i < n; i++ {
		checksum += values[i+n] + 1
	}
	return checksum*10 + len(values)
}

func MapChurn(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 7
	}
	for i := 0; i < n; i++ {
		delete(values, i)
		values[i] = i*5 + 11
	}
	checksum := 0
	for i := 0; i < n; i++ {
		checksum += values[i] + 1
	}
	return checksum*10 + len(values)
}

func MapPair(n int) int {
	values := make(map[Pair]int)
	for i := 0; i < n; i++ {
		values[Pair{Left: i, Right: i*2 + 1}] = i*7 + 3
	}
	checksum := 0
	for i := 0; i < n; i++ {
		checksum += values[Pair{Left: i, Right: i*2 + 1}] + 1
	}
	return checksum*10 + len(values)
}

func MapInterfaceInt(n int) int {
	values := make(map[Dynamic]int)
	for i := 0; i < n; i++ {
		var key Dynamic
		key = i
		values[key] = i*11 + 5
	}
	checksum := 0
	for i := 0; i < n; i++ {
		var key Dynamic
		key = i
		checksum += values[key] + 1
	}
	return checksum*10 + len(values)
}

func MapStringSmall(n int) int {
	values := make(map[string]int)
	for i := 0; i < n; i++ {
		alpha := values["alpha"]
		beta := values["beta"]
		gamma := values["gamma"]
		delta := values["delta"]
		values["alpha"] = alpha + i + 1
		values["beta"] = beta + i + 2
		values["gamma"] = gamma + i + 3
		values["delta"] = delta + i + 4
	}
	alpha := values["alpha"]
	beta := values["beta"]
	gamma := values["gamma"]
	delta := values["delta"]
	return (alpha+beta+gamma+delta)*10 + len(values)
}

func SlicePrealloc(n int) int {
	values := make([]int, 0, n)
	for i := 0; i < n; i++ {
		values = append(values, i*3+1)
	}
	return values[0] + values[len(values)-1] + len(values)
}

func SliceGrow(n int) int {
	var values []int
	for i := 0; i < n; i++ {
		values = append(values, i*3+1)
	}
	return values[0] + values[len(values)-1] + len(values)
}

func SliceCopy(n int) int {
	values := make([]int, n)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 1
	}
	copied := copy(values[1:], values)
	return values[0] + values[len(values)-1] + copied
}

func SliceClear(n int) int {
	values := make([]int, n)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 1
	}
	clear(values)
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum + len(values)
}
