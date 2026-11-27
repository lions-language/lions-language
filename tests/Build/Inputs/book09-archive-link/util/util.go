// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

package util

import (
	_ "example.com/book09/archivefixture/base"
	"fmt"
)

func init() { fmt.Println("util") }

func Value() int { return 22 }
