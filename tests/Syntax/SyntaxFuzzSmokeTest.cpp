// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Basic/Diagnostic.h"
#include "lions/Basic/SourceManager.h"
#include "lions/Lex/Lexer.h"
#include "lions/Parse/SyntaxParser.h"

#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::uint64_t nextRandom(std::uint64_t &state) noexcept {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return state;
}

bool exercise(std::string source, std::uint32_t ordinal) {
  lions::SourceManager sources;
  auto file =
      sources.addVirtualFile("mutation-" + std::to_string(ordinal) + ".go", std::move(source));
  if (!file)
    return false;
  lions::RecordingDiagnosticConsumer consumer;
  lions::DiagnosticOptions diagnostic_options;
  diagnostic_options.error_limit = 8;
  lions::DiagnosticEngine diagnostics(sources, consumer, diagnostic_options);
  auto lexed = lions::lex::Lexer::lex(sources, diagnostics, file.value());
  if (!lexed)
    return false;
  if (!lexed.value().isComplete())
    return false;
  if (lexed.value().hadErrors()) {
    return consumer.diagnostics().size() <= diagnostic_options.error_limit + 1;
  }

  lions::parse::ParserOptions parser_options;
  parser_options.max_nesting = 64;
  auto parsed =
      lions::parse::SyntaxParser::parse(lexed.value(), sources, diagnostics, parser_options);
  if (!parsed || !parsed.value().isComplete())
    return false;
  if (consumer.diagnostics().size() > diagnostic_options.error_limit + 1)
    return false;
  auto reconstructed = parsed.value().tree.reconstructSource(lexed.value(), sources);
  return reconstructed && reconstructed.value() == sources.getContents(file.value()).value();
}

} // namespace

int main() {
  const std::vector<std::string_view> seeds = {
      "package p\nfunc f[T any](x []T) T { for _, v := range x { return v }; panic(0) }\n",
      "//go:build linux && amd64\npackage p\ntype T struct { X int `json:\"x\"` }\n",
      "package p\nfunc f(ch chan int) { select { case x := <-ch: _ = x; default: } }\n",
      "package p\nvar _ = map[string][]int{\"x\": {1, 2, 3}}\n",
  };
  constexpr std::string_view alphabet =
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-*/%&|^<>=!~"
      "()[]{}.,;:\"'` \t\n\r";
  std::uint64_t state = UINT64_C(0x4c494f4e53594e54);
  constexpr std::uint32_t mutation_count = 2048;
  for (std::uint32_t ordinal = 0; ordinal < mutation_count; ++ordinal) {
    std::string input(seeds[nextRandom(state) % seeds.size()]);
    const std::uint32_t edits = 1 + static_cast<std::uint32_t>(nextRandom(state) % 8);
    for (std::uint32_t edit = 0; edit < edits; ++edit) {
      const auto operation = static_cast<std::uint32_t>(nextRandom(state) % 4);
      const std::size_t position = input.empty() ? 0 : nextRandom(state) % (input.size() + 1);
      if (operation == 0 && !input.empty() && position < input.size()) {
        input.erase(position, 1);
      } else if (operation == 1 && input.size() < 4096) {
        input.insert(input.begin() + static_cast<std::ptrdiff_t>(position),
                     alphabet[nextRandom(state) % alphabet.size()]);
      } else if (operation == 2 && !input.empty() && position < input.size()) {
        input[position] = alphabet[nextRandom(state) % alphabet.size()];
      } else if (input.size() < 4096) {
        const char byte = static_cast<char>(nextRandom(state) & 0xffU);
        input.insert(input.begin() + static_cast<std::ptrdiff_t>(position), byte);
      }
    }
    if (!exercise(std::move(input), ordinal)) {
      std::cerr << "FAIL mutation ordinal=" << ordinal << " seed=0x4c494f4e53594e54\n";
      return 1;
    }
  }

  std::string deep = "package p\nvar _ = ";
  deep.append(1024, '(');
  deep += "x";
  deep.append(1024, ')');
  deep += "\n";
  if (!exercise(std::move(deep), mutation_count)) {
    std::cerr << "FAIL bounded nesting recovery\n";
    return 1;
  }

  std::cout << "PASS deterministic syntax fuzz smoke: 2048 mutations, seed "
               "0x4c494f4e53594e54\n";
  return 0;
}
