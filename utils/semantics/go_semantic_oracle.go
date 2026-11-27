// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

// go_semantic_oracle is the public go/types side of the Book 3 focused
// differential. It is executed by the pinned Go 1.24.6 toolchain.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"sort"
	"strings"
)

type query struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type corpusCase struct {
	ID      string  `json:"id"`
	Source  string  `json:"source"`
	Queries []query `json:"queries"`
}

type manifest struct {
	LanguageVersion string       `json:"language_version"`
	Cases           []corpusCase `json:"cases"`
}

type caseResult struct {
	ID       string            `json:"id"`
	Accepted bool              `json:"accepted"`
	Category string            `json:"category"`
	Facts    map[string]string `json:"facts"`
	Errors   []string          `json:"errors"`
}

func category(errors []string) string {
	if len(errors) == 0 {
		return "none"
	}
	message := strings.ToLower(strings.Join(errors, "\n"))
	switch {
	case strings.Contains(message, "impossible type assertion"):
		return "impossible-assertion"
	case strings.Contains(message, "does not implement") || strings.Contains(message, "missing method"):
		return "missing-method"
	case strings.Contains(message, "duplicate case"):
		return "duplicate-case"
	case strings.Contains(message, "mismatched types") || strings.Contains(message, "cannot infer"):
		return "inference"
	case strings.Contains(message, "cannot send to receive-only channel"):
		return "invalid-send"
	case strings.Contains(message, "func init must have no arguments") ||
		strings.Contains(message, "func init must have no parameters"):
		return "invalid-init"
	default:
		return "unclassified"
	}
}

func typeText(typ types.Type) string {
	return types.TypeString(typ, func(*types.Package) string { return "" })
}

func selectionFact(file *ast.File, info *types.Info, name string) string {
	var facts []string
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != name {
			return true
		}
		selection := info.Selections[selector]
		if selection == nil {
			return true
		}
		kind := "field-value"
		if selection.Kind() == types.MethodVal {
			kind = "method-value"
		} else if selection.Kind() == types.MethodExpr {
			kind = "method-expression"
		}
		indices := make([]string, len(selection.Index()))
		for index, value := range selection.Index() {
			indices[index] = fmt.Sprint(value)
		}
		facts = append(facts, fmt.Sprintf("%s|%s|%t", kind, strings.Join(indices, "."),
			selection.Indirect()))
		return true
	})
	sort.Strings(facts)
	return strings.Join(facts, ",")
}

func instanceFact(info *types.Info, name string) string {
	var arguments []string
	for identifier, instance := range info.Instances {
		if identifier.Name != name {
			continue
		}
		values := make([]string, instance.TypeArgs.Len())
		for index := 0; index < instance.TypeArgs.Len(); index++ {
			values[index] = typeText(instance.TypeArgs.At(index))
		}
		arguments = append(arguments, strings.Join(values, ","))
	}
	sort.Strings(arguments)
	return strings.Join(arguments, ";")
}

func checkCase(spec corpusCase, languageVersion string) caseResult {
	result := caseResult{ID: spec.ID, Facts: make(map[string]string)}
	set := token.NewFileSet()
	file, parseError := parser.ParseFile(set, spec.Source, nil, parser.AllErrors)
	if parseError != nil {
		result.Errors = append(result.Errors, parseError.Error())
		result.Category = "parse-error"
		return result
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
		Instances:  make(map[*ast.Ident]types.Instance),
	}
	configuration := types.Config{GoVersion: languageVersion}
	configuration.Error = func(err error) { result.Errors = append(result.Errors, err.Error()) }
	checked, _ := configuration.Check("book03/differential", set, []*ast.File{file}, info)
	result.Accepted = len(result.Errors) == 0
	result.Category = category(result.Errors)
	for _, query := range spec.Queries {
		switch query.Kind {
		case "constant":
			if checked != nil {
				if object, ok := checked.Scope().Lookup(query.Name).(*types.Const); ok {
					result.Facts[query.Kind+":"+query.Name] =
						typeText(object.Type()) + ":" + object.Val().ExactString()
				}
			}
		case "object-type":
			if checked != nil {
				if object := checked.Scope().Lookup(query.Name); object != nil {
					result.Facts[query.Kind+":"+query.Name] = typeText(object.Type())
				}
			}
		case "selection":
			result.Facts[query.Kind+":"+query.Name] = selectionFact(file, info, query.Name)
		case "instance":
			result.Facts[query.Kind+":"+query.Name] = instanceFact(info, query.Name)
		case "init-order":
			var names []string
			for _, initializer := range info.InitOrder {
				for _, variable := range initializer.Lhs {
					names = append(names, variable.Name())
				}
			}
			result.Facts[query.Kind+":"+query.Name] = strings.Join(names, ",")
		}
	}
	return result
}

func main() {
	manifestPath := flag.String("manifest", "", "path to the Book 3 differential manifest")
	flag.Parse()
	if *manifestPath == "" {
		fmt.Fprintln(os.Stderr, "--manifest is required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*manifestPath)
	if err != nil {
		panic(err)
	}
	var corpus manifest
	if err := json.Unmarshal(data, &corpus); err != nil {
		panic(err)
	}
	results := make([]caseResult, 0, len(corpus.Cases))
	for _, spec := range corpus.Cases {
		results = append(results, checkCase(spec, corpus.LanguageVersion))
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		panic(err)
	}
}
