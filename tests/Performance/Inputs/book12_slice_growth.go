// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func SliceGrow64() int {
	var values []int
	for i := 0; i < 64; i++ {
		values = append(values, i+1)
	}
	return len(values)*1000000 + cap(values)*1000 + values[0] + values[len(values)-1]
}

func SliceGrowSmall() int {
	values := make([]int, 3, 3)
	values[0] = 1
	values = append(values, 4, 5)
	return len(values)*1000000 + cap(values)*1000 + values[0] + values[len(values)-1]
}

func SliceGrowThreshold() int {
	values := make([]int, 256, 256)
	values = append(values, 1)
	return len(values)*1000000 + cap(values)*1000 + values[len(values)-1]
}

func SliceGrowSmooth() int {
	values := make([]int, 512, 512)
	values = append(values, 1)
	return len(values)*1000000 + cap(values)*1000 + values[len(values)-1]
}
