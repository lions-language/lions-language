// Copyright 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go-parse-oracle emits one JSON record per input. It is test evidence only;
// the Lions compiler never invokes Go as a parsing fallback.
package main

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
)

type result struct {
	Path  string `json:"path"`
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

func main() {
	encoder := json.NewEncoder(os.Stdout)
	failed := false
	for _, path := range os.Args[1:] {
		_, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.AllErrors|parser.ParseComments)
		record := result{Path: path, Valid: err == nil}
		if err != nil {
			record.Error = err.Error()
		}
		if encodeErr := encoder.Encode(record); encodeErr != nil {
			fmt.Fprintln(os.Stderr, encodeErr)
			failed = true
			break
		}
	}
	if failed {
		os.Exit(1)
	}
}
