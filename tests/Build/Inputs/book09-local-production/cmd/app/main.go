// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"example.com/book09/local/left"
	"example.com/book09/local/right"
)

var Sink int = 0

func init() { Sink = Sink + 1 }

func main() { Sink = left.Value() + right.Value() }
