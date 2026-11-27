// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

// Exceed the function backing budget while every local map remains observable.
func MapPlacementBudget(n int) int {
	m0 := make(map[int]int, n)
	m1 := make(map[int]int, n)
	m2 := make(map[int]int, n)
	m3 := make(map[int]int, n)
	m4 := make(map[int]int, n)
	m5 := make(map[int]int, n)
	m6 := make(map[int]int, n)
	m7 := make(map[int]int, n)
	m8 := make(map[int]int, n)
	m9 := make(map[int]int, n)
	m10 := make(map[int]int, n)
	m11 := make(map[int]int, n)
	m12 := make(map[int]int, n)
	m13 := make(map[int]int, n)
	m14 := make(map[int]int, n)
	m15 := make(map[int]int, n)
	m16 := make(map[int]int, n)
	m17 := make(map[int]int, n)
	m0[0] = n + 0
	m1[0] = n + 1
	m2[0] = n + 2
	m3[0] = n + 3
	m4[0] = n + 4
	m5[0] = n + 5
	m6[0] = n + 6
	m7[0] = n + 7
	m8[0] = n + 8
	m9[0] = n + 9
	m10[0] = n + 10
	m11[0] = n + 11
	m12[0] = n + 12
	m13[0] = n + 13
	m14[0] = n + 14
	m15[0] = n + 15
	m16[0] = n + 16
	m17[0] = n + 17
	checksum := 0
	checksum += m0[0]
	checksum += len(m0)
	checksum += m1[0]
	checksum += len(m1)
	checksum += m2[0]
	checksum += len(m2)
	checksum += m3[0]
	checksum += len(m3)
	checksum += m4[0]
	checksum += len(m4)
	checksum += m5[0]
	checksum += len(m5)
	checksum += m6[0]
	checksum += len(m6)
	checksum += m7[0]
	checksum += len(m7)
	checksum += m8[0]
	checksum += len(m8)
	checksum += m9[0]
	checksum += len(m9)
	checksum += m10[0]
	checksum += len(m10)
	checksum += m11[0]
	checksum += len(m11)
	checksum += m12[0]
	checksum += len(m12)
	checksum += m13[0]
	checksum += len(m13)
	checksum += m14[0]
	checksum += len(m14)
	checksum += m15[0]
	checksum += len(m15)
	checksum += m16[0]
	checksum += len(m16)
	checksum += m17[0]
	checksum += len(m17)
	return checksum
}

// An owner forced to managed placement must not retain a stack-only child.
func MapPlacementNestedBudget(n int) int {
	inner := make(map[int]int)
	outer := make(map[int]map[int]int)
	first := make(map[int]int, n)
	second := make(map[int]int, n)
	inner[0] = n + 1
	outer[0] = inner
	first[0] = n + 2
	second[0] = n + 3
	stored := outer[0]
	checksum := stored[0]
	checksum += first[0]
	checksum += second[0]
	return checksum + len(outer)
}

// Direct aliases and range observation must retain entry sequence bookkeeping.
func MapPlacementRange(n int) int {
	values := make(map[int]int)
	alias := values
	for i := 0; i < n; i++ {
		alias[i] = i + 3
	}
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum
}
