// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/AST/ASTDumper.h"
#include "lions/AST/ASTWalker.h"
#include "lions/Basic/SourceManager.h"

#include <iomanip>
#include <ostream>
#include <string_view>

namespace lions::ast {
namespace {

void printEscaped(std::ostream &output, std::string_view text) {
  constexpr char hex[] = "0123456789ABCDEF";
  output << '"';
  for (const unsigned char byte : text) {
    switch (byte) {
    case '\\':
      output << "\\\\";
      break;
    case '"':
      output << "\\\"";
      break;
    case '\n':
      output << "\\n";
      break;
    case '\r':
      output << "\\r";
      break;
    case '\t':
      output << "\\t";
      break;
    default:
      if (byte >= 0x20U && byte <= 0x7EU) {
        output << static_cast<char>(byte);
      } else {
        output << "\\x" << hex[byte >> 4U] << hex[byte & 0x0FU];
      }
      break;
    }
  }
  output << '"';
}

void printSpelling(std::ostream &output, const SourceManager &sources, SourceSpan span) {
  auto spelling = sources.slice(span);
  if (!spelling) {
    output << "<unavailable>";
    return;
  }
  printEscaped(output, spelling.value());
}

void printSpan(std::ostream &output, SourceSpan span) {
  output << "file=" << span.begin().file().value() << " [" << span.begin().offset() << ','
         << span.end().offset() << ')';
}

class DumpWalker final : public ASTWalker {
public:
  DumpWalker(const SourceManager &sources, std::ostream &output)
      : sources_(sources), output_(output) {}

  WalkAction enter(const ASTNode &node) override {
    for (std::size_t index = 0; index < depth_; ++index) {
      output_ << "  ";
    }
    output_ << nodeKindName(node.kind()) << " #" << node.id().value() << ' ';
    printSpan(output_, node.span());
    printProperties(node);
    output_ << '\n';
    ++depth_;
    return WalkAction::Continue;
  }

  void exit(const ASTNode &) override { --depth_; }

private:
  void printNamedSpan(std::string_view label, SourceSpan span) {
    output_ << ' ' << label << '=';
    printSpelling(output_, sources_, span);
  }

  void printProperties(const ASTNode &node) {
    switch (node.kind()) {
    case NodeKind::File:
      printNamedSpan("package", static_cast<const File &>(node).packageNameSpan());
      break;
    case NodeKind::ParameterDecl:
      printNamedSpan("name", static_cast<const ParameterDecl &>(node).nameSpan());
      break;
    case NodeKind::VariableDecl:
      printNamedSpan("name", static_cast<const VariableDecl &>(node).nameSpan());
      break;
    case NodeKind::FunctionDecl:
      printNamedSpan("name", static_cast<const FunctionDecl &>(node).nameSpan());
      break;
    case NodeKind::AssignmentStmt:
      output_ << " op="
              << assignmentKindName(static_cast<const AssignmentStmt &>(node).assignmentKind());
      break;
    case NodeKind::IdentifierExpr:
      printNamedSpan("name", node.span());
      break;
    case NodeKind::IntegerLiteralExpr:
      printNamedSpan("value", node.span());
      break;
    case NodeKind::UnaryExpr:
      output_ << " op=" << unaryOperatorName(static_cast<const UnaryExpr &>(node).op());
      break;
    case NodeKind::BinaryExpr:
      output_ << " op=" << binaryOperatorName(static_cast<const BinaryExpr &>(node).op());
      break;
    case NodeKind::ErrorDecl:
    case NodeKind::ErrorStmt:
    case NodeKind::DeclStmt:
    case NodeKind::ExprStmt:
    case NodeKind::ReturnStmt:
    case NodeKind::BlockStmt:
    case NodeKind::ErrorExpr:
    case NodeKind::ParenExpr:
    case NodeKind::CallExpr:
      break;
    }
  }

  const SourceManager &sources_;
  std::ostream &output_;
  std::size_t depth_ = 0;
};

} // namespace

void printAST(const ASTNode &root, const SourceManager &sources, std::ostream &output) {
  DumpWalker walker(sources, output);
  static_cast<void>(walkAST(root, walker));
}

} // namespace lions::ast
