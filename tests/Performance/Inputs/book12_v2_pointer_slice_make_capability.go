// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

func V2PointerSliceMake(n int) []*int {
	return make([]*int, n)
}

func V2PointerSliceMakeCheck(n int) int {
	values := make([]*int, n)
	return len(values)*10 + cap(values)
}
