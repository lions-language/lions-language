// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Sema/Sema.h"

#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions::sema {

class SemaImpl final {
public:
  SemaImpl(const ast::File &file, const SourceManager &sources, DiagnosticEngine &diagnostics)
      : file_(file), sources_(sources), diagnostics_(diagnostics),
        had_prior_errors_(diagnostics.hadError()) {}

  SemaResult run() {
    model_.file_ = &file_;
    model_.sources_ = &sources_;
    auto package = text(file_.packageNameSpan());
    if (!package.has_value()) {
      return structuralFailure("Sema cannot read the package name span");
    }
    model_.package_name_ = *package;
    installBuiltins();
    predeclareFunctions();
    for (const ast::Decl *declaration : file_.declarations()) {
      if (diagnostics_.stopped()) {
        break;
      }
      if (const auto *function = ast::dynCast<ast::FunctionDecl>(declaration)) {
        checkFunction(*function);
      }
    }
    const bool complete = !diagnostics_.stopped();
    model_.valid_for_lowering_ =
        complete && error_count_ == 0 && !saw_error_node_ && !had_prior_errors_;
    return SemaResult::success(SemaOutput{std::move(model_), error_count_, complete});
  }

private:
  using Scope = std::unordered_map<std::string, SymbolID>;

  SemaResult structuralFailure(std::string message) {
    auto diagnostic = diagnostics_.report(diag::semaInvalidInput, message);
    if (file_.span().isValid()) {
      static_cast<void>(diagnostic.setPrimary(file_.span()));
    }
    static_cast<void>(diagnostic.emit());
    return SemaResult::failure(SemaFailure{SemaFailureCode::InvalidInput, std::move(message)});
  }

  std::optional<std::string> text(SourceSpan span) const {
    if (!span.isValid()) {
      return std::nullopt;
    }
    auto sliced = sources_.slice(span);
    return sliced ? std::optional<std::string>(sliced.value()) : std::nullopt;
  }

  void diagnose(DiagnosticDefinition definition, std::string message, SourceSpan primary,
                std::optional<SourceSpan> previous = std::nullopt) {
    if (diagnostics_.stopped()) {
      return;
    }
    auto diagnostic = diagnostics_.report(definition, std::move(message));
    static_cast<void>(diagnostic.setPrimary(primary));
    if (previous.has_value()) {
      static_cast<void>(diagnostic.addSecondary(*previous, "previous declaration is here"));
    }
    if (diagnostic.emit()) {
      ++error_count_;
    }
  }

  void installBuiltins() {
    for (const std::string_view name : {std::string_view("false"), std::string_view("true")}) {
      Symbol symbol;
      symbol.kind = SymbolKind::BuiltinConstant;
      symbol.name = name;
      symbol.type = TypeKind::Bool;
      const std::string key(name);
      builtins_.emplace(key, model_.addSymbol(std::move(symbol)));
    }
  }

  TypeKind resolveType(const ast::Expr *expression) {
    if (expression == nullptr) {
      return TypeKind::Void;
    }
    if (ast::isa<ast::ErrorExpr>(expression)) {
      saw_error_node_ = true;
      model_.bindExpression(*expression, TypeKind::Error);
      return TypeKind::Error;
    }
    const auto *identifier = ast::dynCast<ast::IdentifierExpr>(expression);
    const auto name = identifier == nullptr ? std::nullopt : text(identifier->span());
    TypeKind result = TypeKind::Error;
    if (name == std::optional<std::string>("int")) {
      result = TypeKind::Int;
    } else if (name == std::optional<std::string>("bool")) {
      result = TypeKind::Bool;
    } else {
      diagnose(diag::semaUnknownType,
               "unknown type '" + (name.has_value() ? *name : std::string("<invalid>")) + "'",
               expression->span());
    }
    model_.bindExpression(*expression, result);
    return result;
  }

  void predeclareFunctions() {
    for (const ast::Decl *declaration : file_.declarations()) {
      const auto *function = ast::dynCast<ast::FunctionDecl>(declaration);
      if (function == nullptr) {
        continue;
      }
      const auto name = text(function->nameSpan());
      if (!name.has_value()) {
        continue;
      }

      FunctionSignature signature;
      signature.parameters.reserve(function->parameters().size());
      for (const ast::ParameterDecl *parameter : function->parameters()) {
        signature.parameters.push_back(resolveType(&parameter->type()));
      }
      signature.result = resolveType(function->resultType());

      const auto duplicate = package_scope_.find(*name);
      if (duplicate != package_scope_.end()) {
        const Symbol *previous = model_.symbol(duplicate->second);
        diagnose(diag::semaDuplicateName, "function '" + *name + "' is redeclared",
                 function->nameSpan(),
                 previous == nullptr ? std::nullopt
                                     : std::optional<SourceSpan>(previous->declaration_span));
        continue;
      }

      Symbol symbol;
      symbol.kind = SymbolKind::Function;
      symbol.name = *name;
      symbol.type = TypeKind::Function;
      symbol.declaration_span = function->nameSpan();
      symbol.declaration = function;
      symbol.function = std::move(signature);
      const SymbolID id = model_.addSymbol(std::move(symbol));
      package_scope_.emplace(*name, id);
      model_.bindDeclaration(*function, id);

      if (model_.package_name_ == "main" && *name == "main") {
        const Symbol *main_symbol = model_.symbol(id);
        if (main_symbol != nullptr && (!main_symbol->function.parameters.empty() ||
                                       main_symbol->function.result != TypeKind::Void)) {
          diagnose(diag::semaInvalidMain, "func main must have no parameters and no result",
                   function->nameSpan());
        }
      }
    }
  }

  SymbolID lookup(std::string_view name) const {
    for (auto scope = scopes_.rbegin(); scope != scopes_.rend(); ++scope) {
      const auto found = scope->find(std::string(name));
      if (found != scope->end()) {
        return found->second;
      }
    }
    const auto package = package_scope_.find(std::string(name));
    if (package != package_scope_.end()) {
      return package->second;
    }
    const auto builtin = builtins_.find(std::string(name));
    return builtin == builtins_.end() ? SymbolID{} : builtin->second;
  }

  SymbolID declareLocal(const ast::ASTNode &node, SourceSpan name_span, SymbolKind kind,
                        TypeKind type) {
    const auto name = text(name_span);
    if (!name.has_value() || scopes_.empty()) {
      return SymbolID{};
    }
    auto &scope = scopes_.back();
    const auto duplicate = scope.find(*name);
    if (duplicate != scope.end()) {
      const Symbol *previous = model_.symbol(duplicate->second);
      diagnose(diag::semaDuplicateName, "name '" + *name + "' is redeclared in this scope",
               name_span,
               previous == nullptr ? std::nullopt
                                   : std::optional<SourceSpan>(previous->declaration_span));
      return duplicate->second;
    }
    Symbol symbol;
    symbol.kind = kind;
    symbol.name = *name;
    symbol.type = type;
    symbol.declaration_span = name_span;
    symbol.declaration = &node;
    const SymbolID id = model_.addSymbol(std::move(symbol));
    scope.emplace(*name, id);
    model_.bindDeclaration(node, id);
    return id;
  }

  void checkFunction(const ast::FunctionDecl &function) {
    const Symbol *function_symbol = model_.declaredSymbol(function);
    if (function_symbol == nullptr) {
      return;
    }
    const std::string function_name = function_symbol->name;
    const FunctionSignature signature = function_symbol->function;
    current_result_ = signature.result;
    scopes_.clear();
    scopes_.emplace_back();
    for (std::size_t index = 0; index < function.parameters().size(); ++index) {
      const ast::ParameterDecl &parameter = *function.parameters()[index];
      const TypeKind type =
          index < signature.parameters.size() ? signature.parameters[index] : TypeKind::Error;
      static_cast<void>(declareLocal(parameter, parameter.nameSpan(), SymbolKind::Parameter, type));
    }
    const bool returns = checkBlock(function.body(), false);
    if (signature.result != TypeKind::Void && !returns) {
      diagnose(diag::semaMissingReturn,
               "function '" + function_name + "' must return " +
                   std::string(typeKindName(signature.result)),
               function.body().span());
    }
    current_result_ = TypeKind::Error;
    scopes_.clear();
  }

  bool checkBlock(const ast::BlockStmt &block, bool introduce_scope) {
    if (introduce_scope) {
      scopes_.emplace_back();
    }
    bool definitely_returns = false;
    for (const ast::Stmt *statement : block.statements()) {
      definitely_returns = checkStatement(*statement) || definitely_returns;
    }
    if (introduce_scope) {
      scopes_.pop_back();
    }
    return definitely_returns;
  }

  bool checkStatement(const ast::Stmt &statement) {
    if (ast::isa<ast::ErrorStmt>(&statement)) {
      saw_error_node_ = true;
      return false;
    }
    if (const auto *block = ast::dynCast<ast::BlockStmt>(&statement)) {
      return checkBlock(*block, true);
    }
    if (const auto *returned = ast::dynCast<ast::ReturnStmt>(&statement)) {
      const TypeKind expected = current_result_;
      const TypeKind actual =
          returned->result() == nullptr ? TypeKind::Void : checkExpression(*returned->result());
      if (!compatible(expected, actual)) {
        diagnose(diag::semaInvalidReturn,
                 "cannot return " + std::string(typeKindName(actual)) +
                     " from a function returning " + std::string(typeKindName(expected)),
                 returned->span());
      }
      return true;
    }
    if (const auto *declaration_statement = ast::dynCast<ast::DeclStmt>(&statement)) {
      const auto *variable = ast::dynCast<ast::VariableDecl>(&declaration_statement->declaration());
      if (variable != nullptr) {
        TypeKind declared = resolveType(variable->explicitType());
        const TypeKind initializer = variable->initializer() == nullptr
                                         ? TypeKind::Void
                                         : checkExpression(*variable->initializer());
        if (variable->explicitType() == nullptr) {
          declared = initializer;
        } else if (variable->initializer() != nullptr && !compatible(declared, initializer)) {
          diagnose(diag::semaTypeMismatch,
                   "cannot initialize " + std::string(typeKindName(declared)) + " with " +
                       std::string(typeKindName(initializer)),
                   variable->initializer()->span());
        }
        static_cast<void>(
            declareLocal(*variable, variable->nameSpan(), SymbolKind::Local, declared));
      }
      return false;
    }
    if (const auto *assignment = ast::dynCast<ast::AssignmentStmt>(&statement)) {
      const TypeKind value = checkExpression(assignment->value());
      const auto *target = ast::dynCast<ast::IdentifierExpr>(&assignment->target());
      if (target == nullptr) {
        diagnose(diag::semaInvalidAssignment, "assignment target must be an identifier",
                 assignment->target().span());
        static_cast<void>(checkExpression(assignment->target()));
        return false;
      }
      const auto name = text(target->span());
      if (assignment->assignmentKind() == ast::AssignmentKind::Define) {
        if (name.has_value() && scopes_.back().find(*name) != scopes_.back().end()) {
          diagnose(diag::semaInvalidAssignment,
                   "short declaration of '" + *name + "' introduces no new variable",
                   target->span());
          static_cast<void>(checkExpression(*target));
        } else {
          const SymbolID id = declareLocal(*target, target->span(), SymbolKind::Local, value);
          model_.bindExpression(*target, value, id);
        }
      } else {
        const TypeKind target_type = checkExpression(*target);
        const Symbol *symbol = model_.resolvedSymbol(*target);
        if (symbol != nullptr && symbol->kind != SymbolKind::Local &&
            symbol->kind != SymbolKind::Parameter) {
          diagnose(diag::semaInvalidAssignment,
                   "cannot assign to " + std::string(symbolKindName(symbol->kind)) + " '" +
                       symbol->name + "'",
                   target->span());
        } else if (!compatible(target_type, value)) {
          diagnose(diag::semaTypeMismatch,
                   "cannot assign " + std::string(typeKindName(value)) + " to " +
                       std::string(typeKindName(target_type)),
                   assignment->value().span());
        }
      }
      return false;
    }
    if (const auto *expression_statement = ast::dynCast<ast::ExprStmt>(&statement)) {
      static_cast<void>(checkExpression(expression_statement->expression()));
      if (!isCallExpression(expression_statement->expression()) &&
          !isRecoveryExpression(expression_statement->expression())) {
        diagnose(diag::semaInvalidOperand, "expression statement must be a function call",
                 expression_statement->expression().span());
      }
    }
    return false;
  }

  static bool compatible(TypeKind expected, TypeKind actual) noexcept {
    return expected == TypeKind::Error || actual == TypeKind::Error || expected == actual;
  }

  static bool isCallExpression(const ast::Expr &expression) noexcept {
    if (ast::isa<ast::CallExpr>(&expression)) {
      return true;
    }
    const auto *parenthesized = ast::dynCast<ast::ParenExpr>(&expression);
    return parenthesized != nullptr && isCallExpression(parenthesized->expression());
  }

  static bool isRecoveryExpression(const ast::Expr &expression) noexcept {
    if (ast::isa<ast::ErrorExpr>(&expression)) {
      return true;
    }
    const auto *parenthesized = ast::dynCast<ast::ParenExpr>(&expression);
    return parenthesized != nullptr && isRecoveryExpression(parenthesized->expression());
  }

  TypeKind checkExpression(const ast::Expr &expression) {
    if (ast::isa<ast::ErrorExpr>(&expression)) {
      saw_error_node_ = true;
      model_.bindExpression(expression, TypeKind::Error);
      return TypeKind::Error;
    }
    if (ast::isa<ast::IntegerLiteralExpr>(&expression)) {
      TypeKind type = TypeKind::Int;
      const auto spelling = text(expression.span());
      std::uint64_t value = 0;
      if (!spelling.has_value() ||
          std::from_chars(spelling->data(), spelling->data() + spelling->size(), value).ec !=
              std::errc{} ||
          value > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        diagnose(diag::semaIntegerOverflow,
                 "integer literal is not representable by Book 1 target int", expression.span());
        type = TypeKind::Error;
      }
      model_.bindExpression(expression, type);
      return type;
    }
    if (const auto *identifier = ast::dynCast<ast::IdentifierExpr>(&expression)) {
      const auto name = text(identifier->span());
      const SymbolID id = name.has_value() ? lookup(*name) : SymbolID{};
      const Symbol *symbol = model_.symbol(id);
      if (symbol == nullptr) {
        diagnose(diag::semaUndefinedName,
                 "undefined name '" + (name.has_value() ? *name : std::string("<invalid>")) + "'",
                 identifier->span());
        model_.bindExpression(expression, TypeKind::Error);
        return TypeKind::Error;
      }
      model_.bindExpression(expression, symbol->type, id);
      return symbol->type;
    }
    if (const auto *parenthesized = ast::dynCast<ast::ParenExpr>(&expression)) {
      const TypeKind result = checkExpression(parenthesized->expression());
      model_.bindExpression(expression, result);
      return result;
    }
    if (const auto *unary = ast::dynCast<ast::UnaryExpr>(&expression)) {
      const TypeKind operand = checkExpression(unary->operand());
      const TypeKind required =
          unary->op() == ast::UnaryOperator::LogicalNot ? TypeKind::Bool : TypeKind::Int;
      TypeKind result = required;
      if (!compatible(required, operand)) {
        diagnose(diag::semaInvalidOperand,
                 "operator '" + std::string(ast::unaryOperatorName(unary->op())) + "' requires " +
                     std::string(typeKindName(required)) + " operand",
                 unary->operatorSpan());
        result = TypeKind::Error;
      } else if (operand == TypeKind::Error) {
        result = TypeKind::Error;
      }
      model_.bindExpression(expression, result);
      return result;
    }
    if (const auto *binary = ast::dynCast<ast::BinaryExpr>(&expression)) {
      const TypeKind left = checkExpression(binary->left());
      const TypeKind right = checkExpression(binary->right());
      TypeKind required = TypeKind::Int;
      TypeKind result = TypeKind::Int;
      switch (binary->op()) {
      case ast::BinaryOperator::LogicalAnd:
      case ast::BinaryOperator::LogicalOr:
        static_cast<void>(required);
        diagnose(diag::semaInvalidOperand,
                 "short-circuit operator '" + std::string(ast::binaryOperatorName(binary->op())) +
                     "' is outside the Book 1 CFG subset",
                 binary->operatorSpan());
        result = TypeKind::Error;
        model_.bindExpression(expression, result);
        return result;
      case ast::BinaryOperator::Equal:
      case ast::BinaryOperator::NotEqual:
        required = left;
        result = TypeKind::Bool;
        break;
      case ast::BinaryOperator::Less:
      case ast::BinaryOperator::LessEqual:
      case ast::BinaryOperator::Greater:
      case ast::BinaryOperator::GreaterEqual:
        result = TypeKind::Bool;
        break;
      case ast::BinaryOperator::Add:
      case ast::BinaryOperator::Subtract:
      case ast::BinaryOperator::Multiply:
      case ast::BinaryOperator::Divide:
      case ast::BinaryOperator::Remainder:
        break;
      }
      if (!compatible(required, left) || !compatible(required, right) ||
          required == TypeKind::Function || required == TypeKind::Void) {
        diagnose(diag::semaInvalidOperand,
                 "operator '" + std::string(ast::binaryOperatorName(binary->op())) +
                     "' cannot combine " + std::string(typeKindName(left)) + " and " +
                     std::string(typeKindName(right)),
                 binary->operatorSpan());
        result = TypeKind::Error;
      } else if (left == TypeKind::Error || right == TypeKind::Error) {
        result = TypeKind::Error;
      }
      model_.bindExpression(expression, result);
      return result;
    }
    if (const auto *call = ast::dynCast<ast::CallExpr>(&expression)) {
      static_cast<void>(checkExpression(call->callee()));
      const Symbol *callee = model_.resolvedSymbol(call->callee());
      std::vector<TypeKind> arguments;
      arguments.reserve(call->arguments().size());
      for (const ast::Expr *argument : call->arguments()) {
        arguments.push_back(checkExpression(*argument));
      }
      if (callee == nullptr || callee->kind != SymbolKind::Function) {
        diagnose(diag::semaInvalidCall, "called expression is not a function",
                 call->callee().span());
        model_.bindExpression(expression, TypeKind::Error);
        return TypeKind::Error;
      }
      if (arguments.size() != callee->function.parameters.size()) {
        diagnose(diag::semaInvalidCall,
                 "function '" + callee->name + "' expects " +
                     std::to_string(callee->function.parameters.size()) + " argument(s), found " +
                     std::to_string(arguments.size()),
                 call->span());
      } else {
        for (std::size_t index = 0; index < arguments.size(); ++index) {
          if (!compatible(callee->function.parameters[index], arguments[index])) {
            diagnose(diag::semaTypeMismatch,
                     "argument " + std::to_string(index + 1) + " of '" + callee->name +
                         "' requires " +
                         std::string(typeKindName(callee->function.parameters[index])) +
                         ", found " + std::string(typeKindName(arguments[index])),
                     call->arguments()[index]->span());
          }
        }
      }
      model_.bindExpression(expression, callee->function.result);
      return callee->function.result;
    }
    model_.bindExpression(expression, TypeKind::Error);
    return TypeKind::Error;
  }

  const ast::File &file_;
  const SourceManager &sources_;
  DiagnosticEngine &diagnostics_;
  SemanticModel model_;
  std::unordered_map<std::string, SymbolID> package_scope_;
  std::unordered_map<std::string, SymbolID> builtins_;
  std::vector<Scope> scopes_;
  TypeKind current_result_ = TypeKind::Error;
  std::uint32_t error_count_ = 0;
  bool saw_error_node_ = false;
  bool had_prior_errors_ = false;
};

SemaResult Sema::analyze(const ast::File &file, const SourceManager &sources,
                         DiagnosticEngine &diagnostics) {
  if (!file.span().isValid() || !file.hasPackageName()) {
    auto diagnostic = diagnostics.report(diag::semaInvalidInput,
                                         "Sema requires a source-backed file and package name");
    if (file.span().isValid()) {
      static_cast<void>(diagnostic.setPrimary(file.span()));
    }
    static_cast<void>(diagnostic.emit());
    return SemaResult::failure(
        SemaFailure{SemaFailureCode::InvalidInput, "invalid AST input for Sema"});
  }
  return SemaImpl(file, sources, diagnostics).run();
}

void printSemaOutput(const SemaOutput &output, std::ostream &stream) {
  stream << "sema-output complete=" << (output.complete ? "true" : "false")
         << " errors=" << output.semantic_error_count << " package=\"" << output.model.packageName()
         << "\"\n";
  for (const Symbol &symbol : output.model.symbols()) {
    stream << "  symbol #" << symbol.id.value() << ' ' << symbolKindName(symbol.kind) << " name=\""
           << symbol.name << "\" type=" << typeKindName(symbol.type);
    if (symbol.kind == SymbolKind::Function) {
      stream << " signature=(";
      for (std::size_t index = 0; index < symbol.function.parameters.size(); ++index) {
        if (index != 0) {
          stream << ',';
        }
        stream << typeKindName(symbol.function.parameters[index]);
      }
      stream << ")->" << typeKindName(symbol.function.result);
    }
    stream << '\n';
  }
}

} // namespace lions::sema
