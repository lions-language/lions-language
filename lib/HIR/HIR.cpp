// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/HIR/HIR.h"

#include "lions/Basic/SourceManager.h"

#include <charconv>
#include <optional>
#include <ostream>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace lions::hir {

std::string_view exprKindName(ExprKind kind) noexcept {
  switch (kind) {
  case ExprKind::Error:
    return "error";
  case ExprKind::Integer:
    return "integer";
  case ExprKind::Boolean:
    return "boolean";
  case ExprKind::Local:
    return "local";
  case ExprKind::Unary:
    return "unary";
  case ExprKind::Binary:
    return "binary";
  case ExprKind::Call:
    return "call";
  }
  return "<invalid-expr>";
}

std::string_view stmtKindName(StmtKind kind) noexcept {
  switch (kind) {
  case StmtKind::Error:
    return "error";
  case StmtKind::Block:
    return "block";
  case StmtKind::Declare:
    return "declare";
  case StmtKind::Assign:
    return "assign";
  case StmtKind::Evaluate:
    return "evaluate";
  case StmtKind::Return:
    return "return";
  }
  return "<invalid-stmt>";
}

const Expr *Function::expression(ExprID id) const noexcept {
  return !id.isValid() || id.value() > expressions.size() ? nullptr : &expressions[id.value() - 1];
}

const Local *Function::local(LocalID id) const noexcept {
  return !id.isValid() || id.value() > locals.size() ? nullptr : &locals[id.value() - 1];
}

const Function *Module::function(FunctionID id) const noexcept {
  return !id.isValid() || id.value() > functions.size() ? nullptr : &functions[id.value() - 1];
}

namespace {

class LoweringImpl final {
public:
  LoweringImpl(const ast::File &file, const sema::SemanticModel &semantics,
               const SourceManager &sources)
      : file_(file), semantics_(semantics), sources_(sources) {}

  LoweringResult run() {
    module_.package_name = semantics_.packageName();
    predeclareFunctions();
    for (const ast::Decl *declaration : file_.declarations()) {
      const auto *function = ast::dynCast<ast::FunctionDecl>(declaration);
      if (function == nullptr) {
        continue;
      }
      const sema::Symbol *symbol = semantics_.declaredSymbol(*function);
      const auto found = symbol == nullptr ? functions_.end() : functions_.find(symbol->id.value());
      if (found == functions_.end()) {
        continue;
      }
      lowerFunction(*function, found->second);
    }
    return LoweringResult::success(std::move(module_));
  }

private:
  std::optional<std::string> text(SourceSpan span) const {
    auto sliced = sources_.slice(span);
    return sliced ? std::optional<std::string>(sliced.value()) : std::nullopt;
  }

  void predeclareFunctions() {
    for (const ast::Decl *declaration : file_.declarations()) {
      const auto *function = ast::dynCast<ast::FunctionDecl>(declaration);
      const sema::Symbol *symbol =
          function == nullptr ? nullptr : semantics_.declaredSymbol(*function);
      if (symbol == nullptr || symbol->kind != sema::SymbolKind::Function) {
        continue;
      }
      Function lowered;
      lowered.id = FunctionID(static_cast<std::uint32_t>(module_.functions.size() + 1));
      lowered.name = symbol->name;
      lowered.span = function->span();
      lowered.result = symbol->function.result;
      lowered.body.kind = StmtKind::Block;
      lowered.body.span = function->body().span();
      functions_.emplace(symbol->id.value(), lowered.id);
      module_.functions.push_back(std::move(lowered));
    }
  }

  LocalID addLocal(const sema::Symbol &symbol, bool parameter) {
    const LocalID id(static_cast<std::uint32_t>(current_->locals.size() + 1));
    current_->locals.push_back(
        Local{id, symbol.name, symbol.type, symbol.declaration_span, parameter});
    locals_.insert_or_assign(symbol.id.value(), id);
    if (parameter) {
      current_->parameters.push_back(id);
    }
    return id;
  }

  ExprID addExpr(Expr expression) {
    expression.id = ExprID(static_cast<std::uint32_t>(current_->expressions.size() + 1));
    const ExprID id = expression.id;
    current_->expressions.push_back(std::move(expression));
    return id;
  }

  void lowerFunction(const ast::FunctionDecl &function, FunctionID id) {
    current_ = &module_.functions[id.value() - 1];
    locals_.clear();
    for (const ast::ParameterDecl *parameter : function.parameters()) {
      if (const sema::Symbol *symbol = semantics_.declaredSymbol(*parameter)) {
        static_cast<void>(addLocal(*symbol, true));
      }
    }
    current_->body = lowerBlock(function.body());
    current_ = nullptr;
  }

  Stmt lowerBlock(const ast::BlockStmt &block) {
    Stmt result;
    result.kind = StmtKind::Block;
    result.span = block.span();
    result.children.reserve(block.statements().size());
    for (const ast::Stmt *statement : block.statements()) {
      result.children.push_back(lowerStatement(*statement));
    }
    return result;
  }

  Stmt lowerStatement(const ast::Stmt &statement) {
    Stmt result;
    result.span = statement.span();
    if (ast::isa<ast::ErrorStmt>(&statement)) {
      result.kind = StmtKind::Error;
      return result;
    }
    if (const auto *block = ast::dynCast<ast::BlockStmt>(&statement)) {
      return lowerBlock(*block);
    }
    if (const auto *returned = ast::dynCast<ast::ReturnStmt>(&statement)) {
      result.kind = StmtKind::Return;
      if (returned->result() != nullptr) {
        result.expression = lowerExpression(*returned->result());
      }
      return result;
    }
    if (const auto *declaration_statement = ast::dynCast<ast::DeclStmt>(&statement)) {
      const auto *variable = ast::dynCast<ast::VariableDecl>(&declaration_statement->declaration());
      const sema::Symbol *symbol =
          variable == nullptr ? nullptr : semantics_.declaredSymbol(*variable);
      if (symbol == nullptr) {
        result.kind = StmtKind::Error;
        return result;
      }
      result.kind = StmtKind::Declare;
      result.local = addLocal(*symbol, false);
      if (variable->initializer() != nullptr) {
        result.expression = lowerExpression(*variable->initializer());
      } else {
        Expr zero;
        zero.span = variable->nameSpan();
        zero.type = symbol->type;
        zero.kind = symbol->type == TypeKind::Bool ? ExprKind::Boolean : ExprKind::Integer;
        result.expression = addExpr(std::move(zero));
      }
      return result;
    }
    if (const auto *assignment = ast::dynCast<ast::AssignmentStmt>(&statement)) {
      const auto *target = ast::dynCast<ast::IdentifierExpr>(&assignment->target());
      const sema::Symbol *symbol =
          target == nullptr ? nullptr
                            : (assignment->assignmentKind() == ast::AssignmentKind::Define
                                   ? semantics_.declaredSymbol(*target)
                                   : semantics_.resolvedSymbol(*target));
      if (symbol == nullptr) {
        result.kind = StmtKind::Error;
        return result;
      }
      auto local = locals_.find(symbol->id.value());
      if (assignment->assignmentKind() == ast::AssignmentKind::Define) {
        result.kind = StmtKind::Declare;
        result.local = addLocal(*symbol, false);
      } else if (local != locals_.end()) {
        result.kind = StmtKind::Assign;
        result.local = local->second;
      } else {
        result.kind = StmtKind::Error;
        return result;
      }
      result.expression = lowerExpression(assignment->value());
      return result;
    }
    if (const auto *expression = ast::dynCast<ast::ExprStmt>(&statement)) {
      result.kind = StmtKind::Evaluate;
      result.expression = lowerExpression(expression->expression());
      return result;
    }
    result.kind = StmtKind::Error;
    return result;
  }

  ExprID lowerExpression(const ast::Expr &expression) {
    Expr result;
    result.span = expression.span();
    result.type = semantics_.expressionType(expression);
    if (ast::isa<ast::ErrorExpr>(&expression)) {
      result.kind = ExprKind::Error;
      return addExpr(std::move(result));
    }
    if (ast::isa<ast::IntegerLiteralExpr>(&expression)) {
      result.kind = ExprKind::Integer;
      const auto spelling = text(expression.span());
      if (spelling.has_value()) {
        static_cast<void>(
            std::from_chars(spelling->data(), spelling->data() + spelling->size(), result.integer));
      }
      return addExpr(std::move(result));
    }
    if (const auto *identifier = ast::dynCast<ast::IdentifierExpr>(&expression)) {
      const sema::Symbol *symbol = semantics_.resolvedSymbol(*identifier);
      if (symbol != nullptr && symbol->kind == sema::SymbolKind::BuiltinConstant) {
        result.kind = ExprKind::Boolean;
        result.boolean = symbol->name == "true";
      } else if (symbol != nullptr) {
        const auto local = locals_.find(symbol->id.value());
        if (local != locals_.end()) {
          result.kind = ExprKind::Local;
          result.local = local->second;
        } else {
          result.kind = ExprKind::Error;
        }
      }
      return addExpr(std::move(result));
    }
    if (const auto *parenthesized = ast::dynCast<ast::ParenExpr>(&expression)) {
      return lowerExpression(parenthesized->expression());
    }
    if (const auto *unary = ast::dynCast<ast::UnaryExpr>(&expression)) {
      result.kind = ExprKind::Unary;
      result.unary = unary->op();
      result.operands.push_back(lowerExpression(unary->operand()));
      return addExpr(std::move(result));
    }
    if (const auto *binary = ast::dynCast<ast::BinaryExpr>(&expression)) {
      result.kind = ExprKind::Binary;
      result.binary = binary->op();
      result.operands.push_back(lowerExpression(binary->left()));
      result.operands.push_back(lowerExpression(binary->right()));
      return addExpr(std::move(result));
    }
    if (const auto *call = ast::dynCast<ast::CallExpr>(&expression)) {
      result.kind = ExprKind::Call;
      const sema::Symbol *callee = semantics_.resolvedSymbol(call->callee());
      if (callee != nullptr) {
        const auto found = functions_.find(callee->id.value());
        if (found != functions_.end()) {
          result.callee = found->second;
        }
      }
      for (const ast::Expr *argument : call->arguments()) {
        result.operands.push_back(lowerExpression(*argument));
      }
      return addExpr(std::move(result));
    }
    result.kind = ExprKind::Error;
    return addExpr(std::move(result));
  }

  const ast::File &file_;
  const sema::SemanticModel &semantics_;
  const SourceManager &sources_;
  Module module_;
  Function *current_ = nullptr;
  std::unordered_map<std::uint32_t, FunctionID> functions_;
  std::unordered_map<std::uint32_t, LocalID> locals_;
};

void printStatement(const Stmt &statement, std::ostream &stream, unsigned indent) {
  stream << std::string(indent, ' ') << stmtKindName(statement.kind);
  if (statement.local.isValid()) {
    stream << " local=%" << statement.local.value();
  }
  if (statement.expression.isValid()) {
    stream << " expr=%" << statement.expression.value();
  }
  stream << '\n';
  for (const Stmt &child : statement.children) {
    printStatement(child, stream, indent + 2);
  }
}

} // namespace

LoweringResult Lowering::lower(const ast::File &file, const sema::SemanticModel &semantics,
                               const SourceManager &sources) {
  if (!file.span().isValid() || semantics.packageName().empty() ||
      !semantics.isFor(file, sources) || !semantics.isValidForLowering()) {
    return LoweringResult::failure(
        LoweringFailure{LoweringFailureCode::InvalidSemanticModel,
                        "HIR lowering requires a complete source-backed semantic model"});
  }
  return LoweringImpl(file, semantics, sources).run();
}

void printModule(const Module &module, std::ostream &stream) {
  stream << "hir-module package=\"" << module.package_name
         << "\" functions=" << module.functions.size() << '\n';
  for (const Function &function : module.functions) {
    stream << "function @" << function.id.value() << " \"" << function.name << "\" (";
    for (std::size_t index = 0; index < function.parameters.size(); ++index) {
      if (index != 0) {
        stream << ", ";
      }
      const Local *parameter = function.local(function.parameters[index]);
      stream << '%' << function.parameters[index].value() << ':'
             << (parameter == nullptr ? "error" : sema::typeKindName(parameter->type));
    }
    stream << ") -> " << sema::typeKindName(function.result) << '\n';
    for (const Local &local : function.locals) {
      stream << "  local %" << local.id.value() << " \"" << local.name
             << "\" : " << sema::typeKindName(local.type) << (local.parameter ? " parameter" : "")
             << '\n';
    }
    for (const Expr &expression : function.expressions) {
      stream << "  expr %" << expression.id.value() << ' ' << exprKindName(expression.kind) << " : "
             << sema::typeKindName(expression.type);
      if (expression.kind == ExprKind::Integer) {
        stream << " value=" << expression.integer;
      } else if (expression.kind == ExprKind::Boolean) {
        stream << " value=" << (expression.boolean ? "true" : "false");
      } else if (expression.kind == ExprKind::Local) {
        stream << " local=%" << expression.local.value();
      } else if (expression.kind == ExprKind::Unary) {
        stream << " op=" << ast::unaryOperatorName(expression.unary);
      } else if (expression.kind == ExprKind::Binary) {
        stream << " op=" << ast::binaryOperatorName(expression.binary);
      } else if (expression.kind == ExprKind::Call) {
        stream << " callee=@" << expression.callee.value();
      }
      if (!expression.operands.empty()) {
        stream << " operands=";
        for (std::size_t index = 0; index < expression.operands.size(); ++index) {
          stream << (index == 0 ? "" : ",") << '%' << expression.operands[index].value();
        }
      }
      stream << '\n';
    }
    printStatement(function.body, stream, 2);
  }
}

} // namespace lions::hir
