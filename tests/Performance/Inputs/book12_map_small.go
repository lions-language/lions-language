// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func MapSmallZero() int {
	values := make(map[int]int)
	missing := values[99]
	sum := 0
	count := 0
	for key, value := range values {
		sum += key*100 + value
		count++
	}
	return sum*10 + missing*4 + count*2 + len(values)
}

func MapSmallOne() int {
	values := make(map[int]int)
	values[4] = 10
	values[4] = 12
	delete(values, 7)
	delete(values, 4)
	missing := values[4]
	values[4] = 12
	sum := 0
	count := 0
	for key, value := range values {
		sum += key*100 + value
		count++
	}
	return sum*10 + missing*4 + count*2 + len(values)
}

func MapSmallEight() int {
	values := make(map[int]int)
	for i := 0; i < 8; i++ {
		values[i] = i*10 + 1
	}
	missing := values[88]
	values[3] = 99
	delete(values, 5)
	values[5] = 55
	sum := 0
	count := 0
	for key, value := range values {
		sum += key*100 + value
		count++
	}
	return sum*10 + missing*4 + count*2 + len(values)
}

func MapSmallNine() int {
	values := make(map[int]int)
	for i := 0; i < 9; i++ {
		values[i] = i*7 + 2
	}
	delete(values, 1)
	values[8] = 80
	missing := values[42]
	sum := 0
	count := 0
	for key, value := range values {
		sum += key*100 + value
		count++
	}
	return sum*10 + missing*4 + count*2 + len(values)
}
