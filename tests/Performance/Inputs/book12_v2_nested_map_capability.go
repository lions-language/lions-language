// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func V2NestedMap(n int) int {
	inner := make(map[int]int)
	inner[n] = n*3 + 1
	outer := make(map[int]map[int]int)
	outer[1] = inner
	selected := outer[1]
	return selected[n]*10 + len(outer)
}
