// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go-unicode-scan emits the non-ASCII Unicode L, Nd, and Lu ranges used by the
// fixed Go toolchain. It is a build-time provenance tool, not part of Lions.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"unicode"
	"unicode/utf8"
)

type codePointRange struct {
	First uint32 `json:"first"`
	Last  uint32 `json:"last"`
}

type category struct {
	CodePointCount int              `json:"code_point_count"`
	Ranges         []codePointRange `json:"ranges"`
}

type output struct {
	SchemaVersion  int      `json:"schema_version"`
	UnicodeVersion string   `json:"unicode_version"`
	FirstCodePoint uint32   `json:"first_code_point"`
	LastCodePoint  uint32   `json:"last_code_point"`
	Letter         category `json:"letter"`
	Digit          category `json:"digit"`
	Uppercase      category `json:"uppercase"`
}

func collect(predicate func(rune) bool) category {
	result := category{}
	inRange := false
	var first uint32
	var last uint32
	for value := rune(utf8.RuneSelf); value <= utf8.MaxRune; value++ {
		if predicate(value) {
			result.CodePointCount++
			if !inRange {
				first = uint32(value)
				last = uint32(value)
				inRange = true
				continue
			}
			if uint32(value) == last+1 {
				last = uint32(value)
				continue
			}
			result.Ranges = append(result.Ranges, codePointRange{First: first, Last: last})
			first = uint32(value)
			last = uint32(value)
			continue
		}
		if inRange {
			result.Ranges = append(result.Ranges, codePointRange{First: first, Last: last})
			inRange = false
		}
	}
	if inRange {
		result.Ranges = append(result.Ranges, codePointRange{First: first, Last: last})
	}
	return result
}

func main() {
	result := output{
		SchemaVersion:  1,
		UnicodeVersion: unicode.Version,
		FirstCodePoint: utf8.RuneSelf,
		LastCodePoint:  utf8.MaxRune,
		Letter:         collect(unicode.IsLetter),
		Digit:          collect(unicode.IsDigit),
		Uppercase:      collect(unicode.IsUpper),
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
