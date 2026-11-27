// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func V2MapHint(n int) int {
	values := make(map[int]int, n)
	checksum := 0
	for i := 0; i < n; i++ {
		value := i*17 + 4
		values[i] = value
		checksum += value
	}
	return checksum*10 + len(values)
}
