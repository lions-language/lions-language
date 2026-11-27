// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func V2NestedSlice(n int) int {
	inner := make([]int, n)
	outer := make([][]int, 1)
	outer[0] = inner
	selected := outer[0]
	return len(selected)*10 + len(outer)
}
