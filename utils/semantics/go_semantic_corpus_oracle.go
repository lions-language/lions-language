// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go_semantic_corpus_oracle reports the pinned go/types acceptance result for
// the internal/types testdata packages used by the Book 3 full-corpus gate.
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
	"runtime"
	"sort"
	"strings"
)

type unit struct {
	ID    string   `json:"id"`
	Files []string `json:"files"`
}

type diagnostic struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

type result struct {
	ID           string       `json:"id"`
	Files        []string     `json:"files"`
	Accepted     bool         `json:"accepted"`
	GoVersion    string       `json:"go_version"`
	FakeImportC  bool         `json:"fake_import_c"`
	GoTypesAlias string       `json:"go_types_alias,omitempty"`
	Diagnostics  []diagnostic `json:"diagnostics"`
}

func sourceFlags(source []byte) (goVersion string, fakeImportC bool, goTypesAlias string) {
	line := string(source)
	if newline := strings.IndexByte(line, '\n'); newline >= 0 {
		line = line[:newline]
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "//") {
		return "go1.24", false, ""
	}
	fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "//")))
	goVersion = "go1.24"
	for _, field := range fields {
		switch {
		case strings.HasPrefix(field, "-lang="):
			goVersion = strings.TrimPrefix(field, "-lang=")
		case field == "-fakeImportC":
			fakeImportC = true
		case strings.HasPrefix(field, "-gotypesalias="):
			goTypesAlias = strings.TrimPrefix(field, "-gotypesalias=")
		}
	}
	return goVersion, fakeImportC, goTypesAlias
}

func listUnits(root string) ([]unit, error) {
	var units []unit
	for _, section := range []string{"check", "examples", "fixedbugs", "spec"} {
		directory := filepath.Join(root, section)
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			path := filepath.Join(directory, entry.Name())
			if entry.IsDir() {
				children, err := filepath.Glob(filepath.Join(path, "*.go"))
				if err != nil {
					return nil, err
				}
				sort.Strings(children)
				if len(children) != 0 {
					units = append(units, unit{ID: filepath.ToSlash(filepath.Join(section, entry.Name())), Files: children})
				}
				continue
			}
			if strings.HasSuffix(entry.Name(), ".go") {
				units = append(units, unit{ID: filepath.ToSlash(filepath.Join(section, entry.Name())), Files: []string{path}})
			}
		}
	}
	sort.Slice(units, func(i, j int) bool { return units[i].ID < units[j].ID })
	return units, nil
}

func appendError(target *[]diagnostic, fset *token.FileSet, root string, err error) {
	position := token.Position{}
	message := err.Error()
	switch typed := err.(type) {
	case scanner.Error:
		position, message = typed.Pos, typed.Msg
	case *scanner.Error:
		position, message = typed.Pos, typed.Msg
	case types.Error:
		position, message = fset.Position(typed.Pos), typed.Msg
	}
	file := position.Filename
	if relative, relativeErr := filepath.Rel(root, file); relativeErr == nil {
		file = filepath.ToSlash(relative)
	}
	*target = append(*target, diagnostic{
		File: file, Line: position.Line, Column: position.Column, Message: message,
	})
}

func check(root string, item unit) result {
	fset := token.NewFileSet()
	files := make([]*ast.File, 0, len(item.Files))
	diagnostics := make([]diagnostic, 0)
	sources := make([][]byte, 0, len(item.Files))
	for _, filename := range item.Files {
		source, err := os.ReadFile(filename)
		if err != nil {
			appendError(&diagnostics, fset, root, err)
			continue
		}
		sources = append(sources, source)
		parsed, err := parser.ParseFile(fset, filename, source, parser.AllErrors)
		if parsed != nil {
			files = append(files, parsed)
		}
		if list, ok := err.(scanner.ErrorList); ok {
			for _, parseError := range list {
				appendError(&diagnostics, fset, root, parseError)
			}
		} else if err != nil {
			appendError(&diagnostics, fset, root, err)
		}
	}
	goVersion, fakeImportC, goTypesAlias := "go1.24", false, ""
	if len(sources) != 0 {
		goVersion, fakeImportC, goTypesAlias = sourceFlags(sources[0])
	}
	previousDebug := os.Getenv("GODEBUG")
	if goTypesAlias != "" {
		setting := "gotypesalias=" + goTypesAlias
		if previousDebug != "" {
			setting += "," + previousDebug
		}
		_ = os.Setenv("GODEBUG", setting)
	}
	configuration := types.Config{
		GoVersion:   goVersion,
		FakeImportC: fakeImportC,
		Importer:    importer.ForCompiler(fset, runtime.Compiler, nil),
		Error:       func(err error) { appendError(&diagnostics, fset, root, err) },
	}
	packageName := "p"
	if len(files) != 0 && files[0].Name != nil {
		packageName = files[0].Name.Name
	}
	_, _ = configuration.Check(packageName, fset, files, nil)
	if goTypesAlias != "" {
		_ = os.Setenv("GODEBUG", previousDebug)
	}
	return result{
		ID: item.ID, Files: item.Files, Accepted: len(diagnostics) == 0,
		GoVersion: goVersion, FakeImportC: fakeImportC, GoTypesAlias: goTypesAlias,
		Diagnostics: diagnostics,
	}
}

func main() {
	root := flag.String("root", "", "internal/types/testdata directory")
	flag.Parse()
	if *root == "" {
		fmt.Fprintln(os.Stderr, "--root is required")
		os.Exit(2)
	}
	absolute, err := filepath.Abs(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	units, err := listUnits(absolute)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	types.DefPredeclaredTestFuncs()
	results := make([]result, 0, len(units))
	for _, item := range units {
		checked := check(absolute, item)
		for index, file := range checked.Files {
			relative, relativeErr := filepath.Rel(absolute, file)
			if relativeErr == nil {
				checked.Files[index] = filepath.ToSlash(relative)
			}
		}
		results = append(results, checked)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(results); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
