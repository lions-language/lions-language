// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

type V2SliceNode struct {
	Token int
}

func V2PointerSliceStore(values []*V2SliceNode, replacement *V2SliceNode) int {
	values[1] = replacement
	left := values[0]
	right := values[1]
	return left.Token*100 + right.Token*10 + len(values)
}

func V2PointerSliceCopy(values []*V2SliceNode) int {
	copied := copy(values[1:], values)
	first := values[0]
	second := values[1]
	last := values[len(values)-1]
	return first.Token*100 + second.Token*10 + last.Token + copied
}

func V2PointerSliceClear(values []*V2SliceNode) int {
	clear(values[1 : len(values)-1])
	first := values[0]
	last := values[len(values)-1]
	checksum := first.Token + last.Token
	return checksum*10 + len(values)
}
