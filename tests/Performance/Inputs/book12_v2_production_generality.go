// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func V2MapUpdateExisting(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 1
	}
	for i := 0; i < n; i++ {
		values[i] = values[i]*5 + 7
	}
	checksum := 0
	for i := 0; i < n; i++ {
		checksum += values[i]
	}
	return checksum*10 + len(values)
}

func V2MapDelete(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*7 + 3
	}
	for i := 0; i < n; i += 2 {
		delete(values, i)
	}
	checksum := 0
	for i := 1; i < n; i += 2 {
		checksum += values[i]
	}
	return checksum*10 + len(values)
}

func V2MapClear(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i + 1
	}
	clear(values)
	return len(values)
}

func V2MapIterDense(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*11 + 5
	}
	checksum := 0
	for key, value := range values {
		checksum += key*3 + value
	}
	return checksum*10 + len(values)
}

func V2MapIterSparse(n int) int {
	values := make(map[int]int)
	for i := 0; i < n; i++ {
		values[i] = i*13 + 9
	}
	for i := 0; i < n; i += 2 {
		delete(values, i)
	}
	checksum := 0
	for key, value := range values {
		checksum += key*3 + value
	}
	return checksum*10 + len(values)
}

func V2SliceAppendInPlace(n int) int {
	values := make([]int, n, n+1)
	for i := 0; i < n; i++ {
		values[i] = i*3 + 1
	}
	values = append(values, n*3+1)
	return values[0] + values[len(values)-1] + len(values)*10 + cap(values)*100
}

func V2SliceGrowOnce(n int) int {
	values := make([]int, n, n)
	for i := 0; i < n; i++ {
		values[i] = i*5 + 2
	}
	values = append(values, n*5+2)
	// The language promises cap(values) >= len(values), not an exact growth
	// policy shared by every implementation.  Keep the cross-implementation
	// checksum on observable content and length; explicit-capacity kernels below
	// cover exact cap semantics.
	return values[0] + values[len(values)-1] + len(values)*10
}

func V2SliceAppendVariadic(n int) int {
	source := make([]int, n)
	for i := 0; i < n; i++ {
		source[i] = i*7 + 3
	}
	values := make([]int, 0, n)
	values = append(values, source...)
	return values[0] + values[len(values)-1] + len(values)*10 + cap(values)*100
}

func V2SliceSelfAppend(n int) int {
	values := make([]int, n, n*2)
	for i := 0; i < n; i++ {
		values[i] = i*11 + 5
	}
	values = append(values[1:], values...)
	return values[0] + values[n-2] + values[n-1] +
		values[len(values)-1] + len(values)*10 + cap(values)*100
}

func V2SlicePartialClear(n int) int {
	values := make([]int, n)
	for i := 0; i < n; i++ {
		values[i] = i + 1
	}
	clear(values[n/4 : n*3/4])
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum*10 + len(values)
}

func V2SliceLenCap(n int) int {
	values := make([]int, n/2, n)
	for i := 0; i < len(values); i++ {
		values[i] = i*13 + 7
	}
	for i := len(values); i < n; i++ {
		values = append(values, i*13+7)
	}
	checksum := 0
	for _, value := range values {
		checksum += value
	}
	return checksum*10 + len(values)*100 + cap(values)
}
