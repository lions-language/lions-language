// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go_compile_semantic_oracle reports the pinned go/types acceptance result for
// the single-file GOROOT/test cases selected by go/types' TestStdTest and
// TestStdFixed tests. The selection intentionally follows the Go 1.24.6 source
// rather than treating the complete compiler test directory as a type corpus.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type diagnostic struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

type result struct {
	ID               string       `json:"id"`
	File             string       `json:"file"`
	Directive        string       `json:"directive"`
	GoVersion        string       `json:"go_version"`
	ExpectedAccepted bool         `json:"expected_accepted"`
	Accepted         bool         `json:"accepted"`
	Diagnostics      []diagnostic `json:"diagnostics"`
}

type skipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type report struct {
	SchemaVersion   int       `json:"schema_version"`
	SelectionMethod string    `json:"selection_method"`
	Results         []result  `json:"results"`
	Skipped         []skipped `json:"skipped"`
}

var rootIgnored = map[string]string{
	"cmplxdivide.go": "requires companion source file",
	"directive.go":   "compiler directive placement is outside go/types",
	"directive2.go":  "compiler directive placement is outside go/types",
	"embedfunc.go":   "go:embed processing is outside go/types",
	"embedvers.go":   "go:embed processing is outside go/types",
	"linkname2.go":   "go directive validation is outside go/types",
	"linkname3.go":   "go directive validation is outside go/types",
}

var fixedbugsIgnored = map[string]string{
	"bug248.go":      "complex test recipe",
	"bug251.go":      "known go/types issue 34333",
	"bug302.go":      "complex test recipe",
	"bug369.go":      "complex test recipe",
	"bug398.go":      "anonymous interface cycle compatibility case",
	"issue6889.go":   "gc-specific test",
	"issue11362.go":  "canonical import path validation is outside go/types",
	"issue16369.go":  "historical compiler-specific regression",
	"issue18459.go":  "go directive validation is outside go/types",
	"issue18882.go":  "go directive validation is outside go/types",
	"issue20027.go":  "channel element layout limit is outside go/types",
	"issue20529.go":  "stack layout limit is outside go/types",
	"issue20780.go":  "stack layout limit is outside go/types",
	"issue22200.go":  "stack layout limit is outside go/types",
	"issue22200b.go": "stack layout limit is outside go/types",
	"issue25507.go":  "stack layout limit is outside go/types",
	"issue42058a.go": "channel element layout limit is outside go/types",
	"issue42058b.go": "channel element layout limit is outside go/types",
	"issue48097.go":  "go directive and bodyless function validation is outside go/types",
	"issue48230.go":  "go directive validation is outside go/types",
	"issue49767.go":  "channel element layout limit is outside go/types",
	"issue49814.go":  "array layout limit is outside go/types",
	"issue52697.go":  "stack layout limit is outside go/types",
	"issue56103.go":  "anonymous interface cycle compatibility case",
	"bug514.go":      "requires platform-dependent runtime/cgo.Incomplete",
	"issue40954.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"issue42032.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"issue42076.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"issue46903.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"issue51733.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"notinheap2.go":  "requires platform-dependent runtime/cgo.Incomplete",
	"notinheap3.go":  "requires platform-dependent runtime/cgo.Incomplete",
}

func firstComment(filename string) (string, bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	var source [4 << 10]byte
	n, _ := file.Read(source[:])
	files := token.NewFileSet()
	var lexical scanner.Scanner
	lexical.Init(files.AddFile("", files.Base(), n), source[:n], nil, scanner.ScanComments)
	first := ""
	for {
		_, symbol, literal := lexical.Scan()
		switch symbol {
		case token.COMMENT:
			if len(literal) > 1 && literal[1] == '*' {
				literal = literal[:len(literal)-2]
			}
			contents := strings.TrimSpace(literal[2:])
			if strings.HasPrefix(contents, "go:build ") {
				return first, true, nil
			}
			if first == "" {
				first = contents
			}
		case token.PACKAGE, token.EOF:
			return first, false, nil
		}
	}
}

func appendDiagnostic(target *[]diagnostic, files *token.FileSet, root string, err error) {
	position := token.Position{}
	message := err.Error()
	switch typed := err.(type) {
	case scanner.Error:
		position, message = typed.Pos, typed.Msg
	case *scanner.Error:
		position, message = typed.Pos, typed.Msg
	case types.Error:
		position, message = files.Position(typed.Pos), typed.Msg
	}
	filename := position.Filename
	if relative, relativeError := filepath.Rel(root, filename); relativeError == nil {
		filename = filepath.ToSlash(relative)
	}
	*target = append(*target, diagnostic{
		File: filename, Line: position.Line, Column: position.Column, Message: message,
	})
}

func checkFile(root, filename, directive, goVersion string, expectedAccepted bool, sourceImporter types.Importer) result {
	files := token.NewFileSet()
	diagnostics := make([]diagnostic, 0)
	parsed, err := parser.ParseFile(files, filename, nil, 0)
	if err != nil {
		appendDiagnostic(&diagnostics, files, root, err)
	}
	if parsed != nil && err == nil {
		configuration := types.Config{
			GoVersion: goVersion,
			Importer:  sourceImporter,
			Error: func(checkError error) {
				appendDiagnostic(&diagnostics, files, root, checkError)
			},
		}
		_, _ = configuration.Check(filename, files, []*ast.File{parsed}, nil)
	}
	relative, _ := filepath.Rel(root, filename)
	id := filepath.ToSlash(relative)
	effectiveVersion := goVersion
	if effectiveVersion == "" {
		effectiveVersion = "go1.24"
	}
	return result{
		ID: id, File: id, Directive: directive, GoVersion: effectiveVersion,
		ExpectedAccepted: expectedAccepted, Accepted: len(diagnostics) == 0,
		Diagnostics: diagnostics,
	}
}

func listDirectory(root, directory string, ignored map[string]string, sourceImporter types.Importer) ([]result, []skipped, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, nil, err
	}
	results := make([]result, 0)
	skips := make([]skipped, 0)
	for _, entry := range entries {
		filename := filepath.Join(directory, entry.Name())
		relative, _ := filepath.Rel(root, filename)
		id := filepath.ToSlash(relative)
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		if reason, present := ignored[entry.Name()]; present {
			skips = append(skips, skipped{ID: id, Reason: reason})
			continue
		}
		comment, hasBuildTag, commentError := firstComment(filename)
		if commentError != nil {
			return nil, nil, commentError
		}
		if hasBuildTag {
			skips = append(skips, skipped{ID: id, Reason: "build-constrained test"})
			continue
		}
		fields := strings.Fields(comment)
		if len(fields) != 0 && strings.Contains(comment, "-goexperiment") {
			skips = append(skips, skipped{ID: id, Reason: "experiment-specific test"})
			continue
		}
		if len(fields) != 0 && (fields[0] == "skip" || fields[0] == "compiledir") {
			skips = append(skips, skipped{ID: id, Reason: "non-single-file test recipe: " + fields[0]})
			continue
		}
		if len(fields) == 0 || fields[0] != "errorcheck" {
			action := "missing"
			if len(fields) != 0 {
				action = fields[0]
			}
			skips = append(skips, skipped{
				ID: id, Reason: "not a type-error errorcheck recipe: " + action,
			})
			continue
		}
		expectedAccepted := false
		goVersion := ""
		expectTypeError := true
		for _, argument := range fields[1:] {
			switch {
			case argument == "-0" || argument == "-+" || argument == "-std":
				expectTypeError = false
			case strings.HasPrefix(argument, "-lang="):
				goVersion = strings.TrimPrefix(argument, "-lang=")
			}
		}
		if !expectTypeError {
			skips = append(skips, skipped{
				ID: id, Reason: "compiler diagnostic errorcheck without a type error",
			})
			continue
		}
		results = append(results, checkFile(
			root, filename, comment, goVersion, expectedAccepted, sourceImporter,
		))
	}
	return results, skips, nil
}

func classifyRemainingFiles(root string, results []result, skips []skipped) ([]skipped, error) {
	accounted := make(map[string]bool, len(results)+len(skips))
	for _, checked := range results {
		accounted[checked.ID] = true
	}
	for _, excluded := range skips {
		accounted[excluded.ID] = true
	}
	err := filepath.Walk(filepath.Join(root, "test"), func(path string, info os.FileInfo, walkError error) error {
		if walkError != nil {
			return walkError
		}
		if info.IsDir() || !strings.HasSuffix(info.Name(), ".go") {
			return nil
		}
		relative, relativeError := filepath.Rel(root, path)
		if relativeError != nil {
			return relativeError
		}
		id := filepath.ToSlash(relative)
		if !accounted[id] {
			skips = append(skips, skipped{
				ID:     id,
				Reason: "outside go/types.TestStdTest/TestStdFixed top-level single-file selection",
			})
			accounted[id] = true
		}
		return nil
	})
	return skips, err
}

func main() {
	rootArgument := flag.String("root", "", "pinned Go source root")
	flag.Parse()
	if *rootArgument == "" {
		fmt.Fprintln(os.Stderr, "--root is required")
		os.Exit(2)
	}
	root, err := filepath.Abs(*rootArgument)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sourceImporter := importer.ForCompiler(token.NewFileSet(), "source", nil)
	var results []result
	var skips []skipped
	for _, selection := range []struct {
		directory string
		ignored   map[string]string
	}{
		{filepath.Join(root, "test"), rootIgnored},
		{filepath.Join(root, "test", "fixedbugs"), fixedbugsIgnored},
	} {
		selected, excluded, listError := listDirectory(
			root, selection.directory, selection.ignored, sourceImporter,
		)
		if listError != nil {
			fmt.Fprintln(os.Stderr, listError)
			os.Exit(1)
		}
		results = append(results, selected...)
		skips = append(skips, excluded...)
	}
	skips, err = classifyRemainingFiles(root, results, skips)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sort.Slice(results, func(left, right int) bool { return results[left].ID < results[right].ID })
	sort.Slice(skips, func(left, right int) bool { return skips[left].ID < skips[right].ID })
	if len(results)+len(skips) != 3250 {
		fmt.Fprintf(os.Stderr, "compile corpus accounting changed: %d selected + %d skipped\n", len(results), len(skips))
		os.Exit(1)
	}
	for _, checked := range results {
		if checked.ExpectedAccepted != checked.Accepted {
			fmt.Fprintf(os.Stderr, "%s: directive expectation and go/types result differ\n", checked.ID)
			os.Exit(1)
		}
	}
	output := report{
		SchemaVersion:   1,
		SelectionMethod: "go/types.TestStdTest+TestStdFixed rejecting errorcheck@go1.24.6",
		Results:         results,
		Skipped:         skips,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
