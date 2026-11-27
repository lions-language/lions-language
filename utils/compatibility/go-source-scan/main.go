// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go-source-scan extracts syntax-sensitive facts that a byte-oriented search
// cannot distinguish from Go snippets embedded in raw string literals.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var goDirective = regexp.MustCompile(`^//(go:[A-Za-z0-9_.-]+)(?:[ \t]|$)`)

type directive struct {
	Name   string `json:"name"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

type fileFacts struct {
	Path              string      `json:"path"`
	ImportsC          bool        `json:"imports_c,omitempty"`
	Directives        []directive `json:"directives,omitempty"`
	LegacyPlusBuild   []int       `json:"legacy_plus_build_lines,omitempty"`
	LineDirectives    []int       `json:"line_directive_lines,omitempty"`
	LexicalErrorCount int         `json:"lexical_error_count,omitempty"`
}

type scanResult struct {
	SchemaVersion int         `json:"schema_version"`
	Files         []fileFacts `json:"files"`
}

type scannedToken struct {
	token token.Token
	lit   string
}

func physicalPosition(data []byte, offset int) (line int, column int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(data) {
		offset = len(data)
	}
	line = bytes.Count(data[:offset], []byte{'\n'}) + 1
	lastNewline := bytes.LastIndexByte(data[:offset], '\n')
	return line, offset - lastNewline
}

func inspectComment(data []byte, offset int, text string, facts *fileFacts) {
	line, column := physicalPosition(data, offset)
	if match := goDirective.FindStringSubmatch(text); match != nil {
		facts.Directives = append(facts.Directives, directive{
			Name: match[1], Line: line, Column: column,
		})
	}
	if strings.HasPrefix(text, "// +build ") || text == "// +build" {
		facts.LegacyPlusBuild = append(facts.LegacyPlusBuild, line)
	}
	if strings.HasPrefix(text, "//line ") || strings.HasPrefix(text, "/*line ") {
		facts.LineDirectives = append(facts.LineDirectives, line)
	}
}

func hasCImport(tokens []scannedToken) bool {
	for index := 0; index < len(tokens); index++ {
		if tokens[index].token != token.IMPORT {
			continue
		}
		index++
		if index >= len(tokens) {
			return false
		}
		if tokens[index].token == token.STRING {
			path, err := strconv.Unquote(tokens[index].lit)
			if err == nil && path == "C" {
				return true
			}
			continue
		}
		if tokens[index].token != token.LPAREN {
			continue
		}
		for index++; index < len(tokens) && tokens[index].token != token.RPAREN; index++ {
			if tokens[index].token != token.STRING {
				continue
			}
			path, err := strconv.Unquote(tokens[index].lit)
			if err == nil && path == "C" {
				return true
			}
		}
	}
	return false
}

func scanGo(root string, path string) (fileFacts, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileFacts{}, err
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return fileFacts{}, err
	}
	facts := fileFacts{Path: filepath.ToSlash(relative)}
	files := token.NewFileSet()
	file := files.AddFile(path, files.Base(), len(data))
	var lexer scanner.Scanner
	lexer.Init(file, data, func(_ token.Position, _ string) {
		facts.LexicalErrorCount++
	}, scanner.ScanComments)

	var tokens []scannedToken
	for {
		position, kind, literal := lexer.Scan()
		if kind == token.EOF {
			break
		}
		if kind == token.COMMENT {
			inspectComment(data, file.Offset(position), literal, &facts)
			continue
		}
		tokens = append(tokens, scannedToken{token: kind, lit: literal})
	}
	facts.ImportsC = hasCImport(tokens)
	parsed, parseErr := parser.ParseFile(token.NewFileSet(), path, data, parser.ImportsOnly)
	if parseErr == nil {
		parserImportsC := false
		for _, imported := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			if unquoteErr == nil && importPath == "C" {
				parserImportsC = true
			}
		}
		if parserImportsC != facts.ImportsC {
			return fileFacts{}, fmt.Errorf("scanner/parser import-C mismatch in %s", path)
		}
	}
	return facts, nil
}

func scanLineComments(root string, path string, scanLineDirectives bool) (fileFacts, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileFacts{}, err
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return fileFacts{}, err
	}
	facts := fileFacts{Path: filepath.ToSlash(relative)}
	for index, rawLine := range strings.Split(string(data), "\n") {
		text := strings.TrimLeft(rawLine, " \t")
		column := len(rawLine) - len(text) + 1
		if match := goDirective.FindStringSubmatch(text); match != nil {
			facts.Directives = append(facts.Directives, directive{
				Name: match[1], Line: index + 1, Column: column,
			})
		}
		if strings.HasPrefix(text, "// +build ") || text == "// +build" {
			facts.LegacyPlusBuild = append(facts.LegacyPlusBuild, index+1)
		}
		if scanLineDirectives && strings.HasPrefix(text, "//line ") {
			facts.LineDirectives = append(facts.LineDirectives, index+1)
		}
	}
	return facts, nil
}

func run(root string) error {
	sourceRoot := filepath.Join(root, "src")
	var facts []fileFacts
	err := filepath.Walk(sourceRoot, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		var record fileFacts
		var err error
		switch filepath.Ext(path) {
		case ".go":
			record, err = scanGo(root, path)
		case ".s":
			record, err = scanLineComments(root, path, true)
		case ".S", ".sx", ".c", ".cc", ".cpp", ".cxx", ".m",
			".h", ".hh", ".hpp", ".hxx", ".f", ".F", ".for", ".f90",
			".swig", ".swigcxx":
			record, err = scanLineComments(root, path, false)
		default:
			return nil
		}
		if err != nil {
			return err
		}
		facts = append(facts, record)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(facts, func(left int, right int) bool {
		return facts[left].Path < facts[right].Path
	})
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(scanResult{SchemaVersion: 1, Files: facts})
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-source-scan GO_ROOT")
		os.Exit(2)
	}
	root, err := filepath.Abs(os.Args[1])
	if err == nil {
		err = run(root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-source-scan:", err)
		os.Exit(1)
	}
}
