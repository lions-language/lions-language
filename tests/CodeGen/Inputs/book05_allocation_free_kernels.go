// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

//go:noinline
func benchInteger(seed int64, iterations int64) int64 {
	value := seed
	for index := int64(0); index < iterations; index++ {
		value = value*1664525 + 1013904223 + index
	}
	return value
}

//go:noinline
func benchBranch(seed int64, iterations int64) int64 {
	value := seed
	for index := int64(0); index < iterations; index++ {
		if value < 0 {
			value = value*3 + index + 1
		} else {
			value = value*5 - index - 7
		}
	}
	return value
}

//go:noinline
func benchPair(value int64, index int64) (int64, int64) {
	return value*3 + index + 1, value - index*5
}

//go:noinline
func benchCall(seed int64, iterations int64) int64 {
	value := seed
	for index := int64(0); index < iterations; index++ {
		left, right := benchPair(value, index)
		value = left + right
	}
	return value
}
