// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import "fmt"

func arithmetic(input int) int { return input + 41 }

func swap() int {
	x, y := 1, 2
	x, y = y, x
	return x*10 + y
}

func branch(condition bool) int {
	if condition {
		return 1
	}
	return 2
}

func identity[T any](value T) T { return value }

func main() {
	fmt.Printf("arithmetic=%d\n", arithmetic(1))
	fmt.Printf("swap=%d\n", swap())
	fmt.Printf("branch-true=%d\n", branch(true))
	fmt.Printf("branch-false=%d\n", branch(false))
	fmt.Printf("generic-identity=%d\n", identity(42))
}
