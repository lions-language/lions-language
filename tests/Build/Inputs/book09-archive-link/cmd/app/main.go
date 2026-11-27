// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package main

import (
	"example.com/book09/archivefixture/base"
	"example.com/book09/archivefixture/util"
	"fmt"
)

func init() { fmt.Println("main") }

func main() { fmt.Println(base.Value() + util.Value()) }
