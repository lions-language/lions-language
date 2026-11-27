// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package coveragematrix

type V2SliceDynamic interface{}

func V2InterfaceSliceMake(n int) []V2SliceDynamic {
	return make([]V2SliceDynamic, n)
}

func V2InterfaceSliceMakeCheck(n int) int {
	values := make([]V2SliceDynamic, n)
	return len(values)*10 + cap(values)
}
