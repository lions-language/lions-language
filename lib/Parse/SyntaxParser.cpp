// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Parse/SyntaxParser.h"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lions::parse {
namespace {

using lex::Token;
using lex::TokenKind;

bool isBasicLiteral(TokenKind kind) noexcept { return lex::isLiteral(kind); }

bool isAssignmentOperator(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Assign:
  case TokenKind::Define:
  case TokenKind::PlusAssign:
  case TokenKind::MinusAssign:
  case TokenKind::StarAssign:
  case TokenKind::SlashAssign:
  case TokenKind::PercentAssign:
  case TokenKind::AmpersandAssign:
  case TokenKind::PipeAssign:
  case TokenKind::CaretAssign:
  case TokenKind::AndNotAssign:
  case TokenKind::ShiftLeftAssign:
  case TokenKind::ShiftRightAssign:
    return true;
  default:
    return false;
  }
}

int binaryPrecedence(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::OrOr:
    return 1;
  case TokenKind::AndAnd:
    return 2;
  case TokenKind::EqualEqual:
  case TokenKind::BangEqual:
  case TokenKind::Less:
  case TokenKind::LessEqual:
  case TokenKind::Greater:
  case TokenKind::GreaterEqual:
    return 3;
  case TokenKind::Plus:
  case TokenKind::Minus:
  case TokenKind::Pipe:
  case TokenKind::Caret:
    return 4;
  case TokenKind::Star:
  case TokenKind::Slash:
  case TokenKind::Percent:
  case TokenKind::ShiftLeft:
  case TokenKind::ShiftRight:
  case TokenKind::Ampersand:
  case TokenKind::AndNot:
    return 5;
  default:
    return 0;
  }
}

bool isUnaryOperator(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Plus:
  case TokenKind::Minus:
  case TokenKind::Bang:
  case TokenKind::Caret:
  case TokenKind::Star:
  case TokenKind::Ampersand:
  case TokenKind::Arrow:
  case TokenKind::Tilde:
    return true;
  default:
    return false;
  }
}

bool isTypeStart(TokenKind kind) noexcept {
  switch (kind) {
  case TokenKind::Identifier:
  case TokenKind::LeftParen:
  case TokenKind::LeftBracket:
  case TokenKind::Star:
  case TokenKind::KeywordFunc:
  case TokenKind::KeywordInterface:
  case TokenKind::KeywordMap:
  case TokenKind::KeywordChan:
  case TokenKind::KeywordStruct:
  case TokenKind::Arrow:
    return true;
  default:
    return false;
  }
}

bool isExpressionStart(TokenKind kind) noexcept {
  return kind == TokenKind::Identifier || isBasicLiteral(kind) || kind == TokenKind::LeftParen ||
         kind == TokenKind::KeywordFunc || kind == TokenKind::LeftBracket ||
         kind == TokenKind::KeywordStruct || kind == TokenKind::KeywordMap ||
         kind == TokenKind::KeywordChan || kind == TokenKind::KeywordInterface ||
         isUnaryOperator(kind);
}

bool isTopLevelStart(TokenKind kind) noexcept {
  return kind == TokenKind::KeywordImport || kind == TokenKind::KeywordConst ||
         kind == TokenKind::KeywordType || kind == TokenKind::KeywordVar ||
         kind == TokenKind::KeywordFunc;
}

enum class ExpressionForm : std::uint8_t {
  Other,
  Call,
  TypeSwitchGuard,
};

enum class ChannelDirection : std::uint8_t {
  Bidirectional,
  SendOnly,
  ReceiveOnly,
};

struct TypeForm final {
  std::vector<ChannelDirection> channel_chain;
};

struct ExpressionResult final {
  ExpressionForm form = ExpressionForm::Other;
  std::vector<ChannelDirection> channel_chain;
};

struct ExpressionListResult final {
  std::size_t count = 0;
  ExpressionForm only_form = ExpressionForm::Other;
};

class SyntaxParserImpl final {
public:
  SyntaxParserImpl(const lex::TokenBuffer &buffer, const SourceManager &sources,
                   DiagnosticEngine &diagnostics, ParserOptions options)
      : tokens_(buffer.tokens()), diagnostics_(diagnostics), options_(options),
        builder_(buffer.file()) {
    static_cast<void>(sources);
  }

  SyntaxParseOutput run() {
    NodeScope file(*this, SyntaxKind::SourceFile);
    parsePackageClause();
    bool seen_non_import = false;
    while (!at(TokenKind::EndOfFile)) {
      if (diagnostics_.stopped()) {
        drain();
        break;
      }
      if (consume(TokenKind::Semicolon)) {
        continue;
      }
      const std::size_t before = index_;
      if (at(TokenKind::KeywordImport)) {
        if (seen_non_import) {
          error("imports must appear before other declarations");
        }
        parseImportDecl();
      } else if (at(TokenKind::KeywordConst)) {
        seen_non_import = true;
        parseConstDecl();
      } else if (at(TokenKind::KeywordType)) {
        seen_non_import = true;
        parseTypeDecl();
      } else if (at(TokenKind::KeywordVar)) {
        seen_non_import = true;
        parseVarDecl();
      } else if (at(TokenKind::KeywordFunc)) {
        seen_non_import = true;
        parseFuncDecl();
      } else {
        error("expected a top-level declaration");
        recoverTo({TokenKind::Semicolon, TokenKind::KeywordImport, TokenKind::KeywordConst,
                   TokenKind::KeywordType, TokenKind::KeywordVar, TokenKind::KeywordFunc,
                   TokenKind::EndOfFile});
      }
      if (isTopLevelStart(currentKind()) || at(TokenKind::EndOfFile)) {
        if (index_ != before) {
          error("expected semicolon or newline after top-level declaration");
        }
      } else {
        static_cast<void>(consume(TokenKind::Semicolon));
      }
      ensureProgress(before);
    }
    const std::size_t consumed = index_;
    file.finish();
    return SyntaxParseOutput{builder_.take(), syntax_errors_, consumed, at(TokenKind::EndOfFile)};
  }

private:
  class NodeScope final {
  public:
    NodeScope(SyntaxParserImpl &parser, SyntaxKind kind)
        : parser_(&parser),
          index_(parser.builder_.start(kind, static_cast<std::uint32_t>(parser.index_))) {}
    NodeScope(const NodeScope &) = delete;
    NodeScope &operator=(const NodeScope &) = delete;
    ~NodeScope() {
      if (parser_ != nullptr) {
        parser_->builder_.finish(static_cast<std::uint32_t>(parser_->index_));
      }
    }
    void finish() {
      assert(parser_ != nullptr);
      parser_->builder_.finish(static_cast<std::uint32_t>(parser_->index_));
      parser_ = nullptr;
    }
    [[nodiscard]] std::uint32_t index() const noexcept { return index_; }

  private:
    SyntaxParserImpl *parser_;
    std::uint32_t index_;
  };

  [[nodiscard]] TokenKind currentKind() const noexcept { return tokens_[index_].kind(); }
  [[nodiscard]] bool at(TokenKind kind) const noexcept { return currentKind() == kind; }
  [[nodiscard]] TokenKind peek(std::size_t distance = 1) const noexcept {
    const std::size_t target = index_ + distance;
    return target < tokens_.size() ? tokens_[target].kind() : TokenKind::EndOfFile;
  }

  [[nodiscard]] bool bracketFollowedByType(std::size_t distance = 0) const noexcept {
    const std::size_t bracket = index_ + distance;
    if (bracket >= tokens_.size() || tokens_[bracket].kind() != TokenKind::LeftBracket)
      return false;
    std::uint32_t depth = 0;
    for (std::size_t cursor = bracket; cursor < tokens_.size(); ++cursor) {
      if (tokens_[cursor].kind() == TokenKind::LeftBracket)
        ++depth;
      else if (tokens_[cursor].kind() == TokenKind::RightBracket) {
        if (--depth == 0) {
          return cursor + 1 < tokens_.size() && isTypeStart(tokens_[cursor + 1].kind());
        }
      }
    }
    return false;
  }

  [[nodiscard]] bool looksLikeTypeParameters() const noexcept {
    if (!at(TokenKind::LeftBracket) || peek() != TokenKind::Identifier)
      return false;
    switch (peek(2)) {
    case TokenKind::RightBracket:
    case TokenKind::Dot:
    case TokenKind::Plus:
    case TokenKind::Minus:
    case TokenKind::Star:
    case TokenKind::Slash:
    case TokenKind::Percent:
    case TokenKind::ShiftLeft:
    case TokenKind::ShiftRight:
    case TokenKind::Ampersand:
    case TokenKind::AndNot:
    case TokenKind::Caret:
      return false;
    default:
      return true;
    }
  }

  [[nodiscard]] bool looksLikeTypeSwitch() const noexcept {
    std::uint32_t parentheses = 0;
    std::uint32_t brackets = 0;
    for (std::size_t cursor = index_ + 1; cursor + 3 < tokens_.size(); ++cursor) {
      const TokenKind kind = tokens_[cursor].kind();
      if (kind == TokenKind::LeftParen)
        ++parentheses;
      else if (kind == TokenKind::RightParen && parentheses != 0)
        --parentheses;
      else if (kind == TokenKind::LeftBracket)
        ++brackets;
      else if (kind == TokenKind::RightBracket && brackets != 0)
        --brackets;
      else if (kind == TokenKind::LeftBrace && parentheses == 0 && brackets == 0) {
        // A type or composite literal may itself contain braces in the switch
        // header (`interface{}(x).(type)`, `T{}.Field`).  Skip such a balanced
        // primary-expression suffix when another suffix or the actual switch
        // body follows it; otherwise this brace starts the body and bounds the
        // contextual lookahead.
        std::uint32_t braces = 1;
        std::size_t close = cursor + 1;
        for (; close < tokens_.size() && braces != 0; ++close) {
          if (tokens_[close].kind() == TokenKind::LeftBrace)
            ++braces;
          else if (tokens_[close].kind() == TokenKind::RightBrace)
            --braces;
        }
        if (braces != 0 || close >= tokens_.size())
          return false;
        const TokenKind after = tokens_[close].kind();
        if (after == TokenKind::LeftParen || after == TokenKind::LeftBracket ||
            after == TokenKind::LeftBrace || after == TokenKind::Dot ||
            binaryPrecedence(after) != 0) {
          cursor = close - 1;
          continue;
        }
        return false;
      }
      if (kind == TokenKind::Dot && tokens_[cursor + 1].kind() == TokenKind::LeftParen &&
          tokens_[cursor + 2].kind() == TokenKind::KeywordType &&
          tokens_[cursor + 3].kind() == TokenKind::RightParen) {
        return true;
      }
    }
    return false;
  }

  void advance() noexcept {
    if (!at(TokenKind::EndOfFile)) {
      ++index_;
    }
  }

  [[nodiscard]] bool consume(TokenKind kind) noexcept {
    if (!at(kind)) {
      return false;
    }
    advance();
    return true;
  }

  bool expect(TokenKind kind, std::string_view description) {
    if (consume(kind)) {
      return true;
    }
    error("expected " + std::string(description) + ", found '" +
          std::string(lex::tokenKindName(currentKind())) + "'");
    return false;
  }

  void error(std::string message) {
    builder_.markError();
    if (diagnostics_.stopped()) {
      return;
    }
    // One primary diagnostic per cursor position suppresses the common
    // missing-token cascade while still allowing recovery after progress.
    if (last_error_index_.has_value() && *last_error_index_ == index_) {
      return;
    }
    auto diagnostic = diagnostics_.report(diag::parseUnexpectedToken, std::move(message));
    static_cast<void>(diagnostic.setPrimary(tokens_[index_].span()));
    if (diagnostic.emit()) {
      ++syntax_errors_;
      last_error_index_ = index_;
    }
  }

  void recoverTo(std::initializer_list<TokenKind> stop) {
    NodeScope recovery(*this, SyntaxKind::Error);
    while (!at(TokenKind::EndOfFile)) {
      for (TokenKind kind : stop) {
        if (at(kind)) {
          return;
        }
      }
      advance();
    }
  }

  void ensureProgress(std::size_t before) {
    if (index_ == before && !at(TokenKind::EndOfFile)) {
      NodeScope recovery(*this, SyntaxKind::Error);
      error("parser recovery made no progress; discarding one token");
      advance();
    }
  }

  void drain() noexcept {
    while (!at(TokenKind::EndOfFile)) {
      advance();
    }
  }

  [[nodiscard]] bool enterNesting() {
    if (nesting_ < options_.max_nesting) {
      ++nesting_;
      return true;
    }
    if (!nesting_limit_reported_) {
      error("parser nesting limit of " + std::to_string(options_.max_nesting) + " exceeded");
      nesting_limit_reported_ = true;
    }
    return false;
  }

  void leaveNesting() noexcept {
    assert(nesting_ != 0);
    --nesting_;
  }

  void skipBalanced(TokenKind open, TokenKind close) {
    // Every caller has already consumed the opening delimiter.  Starting at
    // zero would underflow on the first closing delimiter exactly on the
    // resource-limit recovery path that this helper is meant to protect.
    std::uint32_t balance = 1;
    while (!at(TokenKind::EndOfFile) && balance != 0) {
      if (at(open)) {
        ++balance;
      } else if (at(close)) {
        --balance;
      }
      advance();
    }
  }

  void parsePackageClause() {
    NodeScope node(*this, SyntaxKind::PackageClause);
    if (!expect(TokenKind::KeywordPackage, "'package' as the first source token")) {
      recoverTo({TokenKind::KeywordPackage, TokenKind::Semicolon, TokenKind::EndOfFile});
      static_cast<void>(consume(TokenKind::KeywordPackage));
    }
    expect(TokenKind::Identifier, "a package name");
    if (!consume(TokenKind::Semicolon)) {
      error("expected semicolon or newline after package clause");
      recoverTo({TokenKind::Semicolon, TokenKind::KeywordImport, TokenKind::KeywordConst,
                 TokenKind::KeywordType, TokenKind::KeywordVar, TokenKind::KeywordFunc,
                 TokenKind::EndOfFile});
      static_cast<void>(consume(TokenKind::Semicolon));
    }
  }

  template <typename ParseSpec>
  void parseDeclarationGroup(SyntaxKind declaration_kind, TokenKind keyword, ParseSpec parse_spec) {
    NodeScope declaration(*this, declaration_kind);
    const bool consumed_keyword = consume(keyword);
    assert(consumed_keyword);
    if (!consumed_keyword)
      return;
    if (!consume(TokenKind::LeftParen)) {
      parse_spec();
      return;
    }
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
      return;
    }
    while (!at(TokenKind::RightParen) && !at(TokenKind::EndOfFile)) {
      if (consume(TokenKind::Semicolon))
        continue;
      const std::size_t before = index_;
      parse_spec();
      if (!at(TokenKind::RightParen) && !consume(TokenKind::Semicolon)) {
        error("expected semicolon or newline in declaration group");
        recoverTo({TokenKind::Semicolon, TokenKind::RightParen, TokenKind::EndOfFile});
        static_cast<void>(consume(TokenKind::Semicolon));
      }
      ensureProgress(before);
    }
    expect(TokenKind::RightParen, "')' to close declaration group");
    leaveNesting();
  }

  void parseImportDecl() {
    parseDeclarationGroup(SyntaxKind::ImportDecl, TokenKind::KeywordImport,
                          [this] { parseImportSpec(); });
  }

  void parseImportSpec() {
    NodeScope spec(*this, SyntaxKind::ImportSpec);
    if (at(TokenKind::Identifier) || at(TokenKind::Dot))
      advance();
    if (!expect(TokenKind::StringLiteral, "a string import path")) {
      recoverTo({TokenKind::Semicolon, TokenKind::RightParen, TokenKind::EndOfFile});
    }
  }

  void parseConstDecl() {
    parseDeclarationGroup(SyntaxKind::ConstDecl, TokenKind::KeywordConst,
                          [this] { parseConstSpec(); });
  }

  void parseConstSpec() {
    NodeScope spec(*this, SyntaxKind::ConstSpec);
    parseIdentifierList();
    if (at(TokenKind::Assign)) {
      advance();
      static_cast<void>(parseExpressionList());
      return;
    }
    if (!at(TokenKind::Semicolon) && !at(TokenKind::RightParen) && !at(TokenKind::EndOfFile)) {
      parseType();
      if (consume(TokenKind::Assign))
        static_cast<void>(parseExpressionList());
    }
  }

  void parseTypeDecl() {
    parseDeclarationGroup(SyntaxKind::TypeDecl, TokenKind::KeywordType,
                          [this] { parseTypeSpec(); });
  }

  void parseTypeSpec() {
    NodeScope spec(*this, SyntaxKind::TypeSpec);
    expect(TokenKind::Identifier, "a declared type name");
    if (at(TokenKind::LeftBracket) && looksLikeTypeParameters())
      parseTypeParameters();
    static_cast<void>(consume(TokenKind::Assign));
    parseType();
  }

  void parseVarDecl() {
    parseDeclarationGroup(SyntaxKind::VarDecl, TokenKind::KeywordVar, [this] { parseVarSpec(); });
  }

  void parseVarSpec() {
    NodeScope spec(*this, SyntaxKind::VarSpec);
    parseIdentifierList();
    if (consume(TokenKind::Assign)) {
      static_cast<void>(parseExpressionList());
      return;
    }
    parseType();
    if (consume(TokenKind::Assign))
      static_cast<void>(parseExpressionList());
  }

  void parseFuncDecl() {
    const std::size_t begin = index_;
    assert(at(TokenKind::KeywordFunc));
    advance();
    const bool method = at(TokenKind::LeftParen);
    NodeScope declaration(*this, method ? SyntaxKind::MethodDecl : SyntaxKind::FuncDecl);
    if (method) {
      NodeScope receiver(*this, SyntaxKind::Receiver);
      parseParameterList(false);
    }
    expect(TokenKind::Identifier, method ? "a method name" : "a function name");
    if (at(TokenKind::LeftBracket)) {
      if (method)
        error("method must have no type parameters");
      parseTypeParameters();
    }
    parseSignature();
    if (at(TokenKind::LeftBrace))
      parseBlock();
    if (index_ == begin + 1)
      ensureProgress(begin);
  }

  void parseIdentifierList() {
    if (!expect(TokenKind::Identifier, "an identifier"))
      return;
    while (consume(TokenKind::Comma)) {
      if (!expect(TokenKind::Identifier, "an identifier after ','"))
        break;
    }
  }

  void parseTypeParameters() {
    NodeScope parameters(*this, SyntaxKind::TypeParameters);
    if (!expect(TokenKind::LeftBracket, "'[' to start type parameters"))
      return;
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBracket, TokenKind::RightBracket);
      return;
    }
    if (at(TokenKind::RightBracket))
      error("empty type parameter list");
    while (!at(TokenKind::RightBracket) && !at(TokenKind::EndOfFile)) {
      const std::size_t before = index_;
      NodeScope parameter(*this, SyntaxKind::ParameterDecl);
      if (!expect(TokenKind::Identifier, "a type parameter name")) {
        recoverTo({TokenKind::Comma, TokenKind::RightBracket, TokenKind::EndOfFile});
      } else {
        while (at(TokenKind::Comma) && peek() == TokenKind::Identifier &&
               peek(2) != TokenKind::RightBracket) {
          advance();
          advance();
        }
        if (isTypeStart(currentKind()) || at(TokenKind::Tilde))
          parseTypeElement();
        else
          error("expected a type constraint");
      }
      ensureProgress(before);
      if (!consume(TokenKind::Comma))
        break;
    }
    expect(TokenKind::RightBracket, "']' to close type parameters");
    leaveNesting();
  }

  void parseSignature() {
    parseParameterList(false);
    if (at(TokenKind::LeftParen))
      parseParameterList(false);
    else if (isTypeStart(currentKind()))
      parseType();
  }

  void parseParameterList(bool type_parameters) {
    NodeScope list(*this, SyntaxKind::ParameterList);
    if (!expect(TokenKind::LeftParen, "'(' to start parameter list"))
      return;
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
      return;
    }
    bool saw_variadic = false;
    enum class ParameterForm : std::uint8_t { AmbiguousNameOrType, Named, TypeOnly };
    std::vector<ParameterForm> forms;
    while (!at(TokenKind::RightParen) && !at(TokenKind::EndOfFile)) {
      const std::size_t before = index_;
      NodeScope parameter(*this, SyntaxKind::ParameterDecl);
      if (consume(TokenKind::Ellipsis)) {
        saw_variadic = true;
        forms.push_back(ParameterForm::TypeOnly);
        parseType();
      } else if (at(TokenKind::Identifier) && peek() == TokenKind::Ellipsis) {
        advance();
        advance();
        saw_variadic = true;
        forms.push_back(ParameterForm::Named);
        parseType();
      } else if (at(TokenKind::Identifier) && (isTypeStart(peek()) || peek() == TokenKind::Arrow) &&
                 (peek() != TokenKind::LeftBracket || bracketFollowedByType(1))) {
        advance(); // parameter name
        forms.push_back(ParameterForm::Named);
        parseType();
      } else if (isTypeStart(currentKind())) {
        const bool ambiguous_identifier =
            at(TokenKind::Identifier) &&
            (peek() == TokenKind::Comma || peek() == TokenKind::RightParen);
        forms.push_back(ambiguous_identifier ? ParameterForm::AmbiguousNameOrType
                                             : ParameterForm::TypeOnly);
        parseType();
        // Adjacent type syntax is the named form: `name Type`. A comma chain
        // such as `a, b Type` is represented by separate ParameterDecl nodes;
        // Book 3 resolves which identifiers are names after parsing.
        if (isTypeStart(currentKind()) && !at(TokenKind::LeftParen))
          parseType();
      } else {
        error(type_parameters ? "expected a type parameter" : "expected a parameter");
        recoverTo({TokenKind::Comma, TokenKind::RightParen, TokenKind::EndOfFile});
      }
      ensureProgress(before);
      if (!consume(TokenKind::Comma))
        break;
      if (saw_variadic && !at(TokenKind::RightParen)) {
        error("variadic parameter must be the final parameter");
      }
    }
    expect(TokenKind::RightParen, "')' to close parameter list");
    const bool has_named =
        std::find(forms.begin(), forms.end(), ParameterForm::Named) != forms.end();
    if (has_named) {
      const bool has_type_only =
          std::find(forms.begin(), forms.end(), ParameterForm::TypeOnly) != forms.end();
      if (has_type_only) {
        error(type_parameters ? "missing type parameter name" : "missing parameter name");
      }
      const auto last_named = std::find(forms.rbegin(), forms.rend(), ParameterForm::Named);
      if (last_named != forms.rend() &&
          std::find(forms.rbegin(), last_named, ParameterForm::AmbiguousNameOrType) != last_named) {
        error(type_parameters ? "missing type parameter constraint" : "missing parameter type");
      }
    }
    leaveNesting();
  }

  TypeForm parseType() {
    NodeScope type(*this, SyntaxKind::Type);
    const std::size_t before = index_;
    TypeForm result;
    switch (currentKind()) {
    case TokenKind::Identifier:
      advance();
      if (consume(TokenKind::Dot))
        expect(TokenKind::Identifier, "a qualified type name");
      if (at(TokenKind::LeftBracket))
        parseTypeArguments();
      break;
    case TokenKind::LeftParen:
      advance();
      if (!enterNesting()) {
        skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
        break;
      }
      result = parseType();
      expect(TokenKind::RightParen, "')' to close parenthesized type");
      leaveNesting();
      break;
    case TokenKind::LeftBracket:
      parseArrayOrSliceType();
      break;
    case TokenKind::Star: {
      NodeScope pointer(*this, SyntaxKind::PointerType);
      advance();
      parseType();
      break;
    }
    case TokenKind::KeywordFunc: {
      NodeScope function(*this, SyntaxKind::FunctionType);
      advance();
      parseSignature();
      break;
    }
    case TokenKind::KeywordStruct:
      parseStructType();
      break;
    case TokenKind::KeywordInterface:
      parseInterfaceType();
      break;
    case TokenKind::KeywordMap: {
      NodeScope map(*this, SyntaxKind::MapType);
      advance();
      expect(TokenKind::LeftBracket, "'[' after 'map'");
      parseType();
      expect(TokenKind::RightBracket, "']' after map key type");
      parseType();
      break;
    }
    case TokenKind::KeywordChan: {
      NodeScope channel(*this, SyntaxKind::ChannelType);
      advance();
      const ChannelDirection direction = consume(TokenKind::Arrow)
                                             ? ChannelDirection::SendOnly
                                             : ChannelDirection::Bidirectional;
      TypeForm element = parseType();
      result.channel_chain.push_back(direction);
      result.channel_chain.insert(result.channel_chain.end(), element.channel_chain.begin(),
                                  element.channel_chain.end());
      break;
    }
    case TokenKind::Arrow: {
      NodeScope channel(*this, SyntaxKind::ChannelType);
      advance();
      expect(TokenKind::KeywordChan, "'chan' after '<-'");
      TypeForm element = parseType();
      result.channel_chain.push_back(ChannelDirection::ReceiveOnly);
      result.channel_chain.insert(result.channel_chain.end(), element.channel_chain.begin(),
                                  element.channel_chain.end());
      break;
    }
    default:
      error("expected a type");
      if (!at(TokenKind::Semicolon) && !at(TokenKind::Comma) && !at(TokenKind::RightParen) &&
          !at(TokenKind::RightBracket) && !at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
        advance();
      }
      break;
    }
    if (index_ == before)
      builder_.markError();
    return result;
  }

  void parseTypeArguments() {
    NodeScope arguments(*this, SyntaxKind::TypeParameters);
    expect(TokenKind::LeftBracket, "'[' to start type arguments");
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBracket, TokenKind::RightBracket);
      return;
    }
    if (!at(TokenKind::RightBracket)) {
      parseType();
      while (consume(TokenKind::Comma)) {
        if (at(TokenKind::RightBracket))
          break;
        parseType();
      }
    } else {
      error("empty type argument list");
    }
    expect(TokenKind::RightBracket, "']' to close type arguments");
    leaveNesting();
  }

  void parseArrayOrSliceType() {
    assert(at(TokenKind::LeftBracket));
    const bool slice = peek() == TokenKind::RightBracket;
    NodeScope type(*this, slice ? SyntaxKind::SliceType : SyntaxKind::ArrayType);
    advance();
    if (consume(TokenKind::RightBracket)) {
      parseType();
      return;
    }
    if (consume(TokenKind::Ellipsis)) {
      // inferred array length
    } else {
      const bool old_composite = allow_composite_literal_;
      allow_composite_literal_ = true;
      parseExpression();
      allow_composite_literal_ = old_composite;
    }
    expect(TokenKind::RightBracket, "']' after array length");
    parseType();
  }

  void parseStructType() {
    NodeScope structure(*this, SyntaxKind::StructType);
    advance();
    if (!expect(TokenKind::LeftBrace, "'{' after 'struct'"))
      return;
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return;
    }
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      if (consume(TokenKind::Semicolon))
        continue;
      const std::size_t before = index_;
      NodeScope field(*this, SyntaxKind::FieldDecl);
      if (consume(TokenKind::Star)) {
        expect(TokenKind::Identifier, "an embedded type name");
        if (consume(TokenKind::Dot))
          expect(TokenKind::Identifier, "a qualified type name");
        if (at(TokenKind::LeftBracket))
          parseTypeArguments();
      } else if (at(TokenKind::Identifier)) {
        advance();
        if (at(TokenKind::Dot)) {
          advance();
          expect(TokenKind::Identifier, "a qualified embedded type name");
          if (at(TokenKind::LeftBracket))
            parseTypeArguments();
        } else if (at(TokenKind::LeftBracket)) {
          if (bracketFollowedByType())
            parseType();
          else
            parseTypeArguments();
        } else {
          bool requires_field_type = false;
          while (consume(TokenKind::Comma)) {
            requires_field_type = true;
            expect(TokenKind::Identifier, "a field name");
          }
          if (isTypeStart(currentKind())) {
            parseType();
          } else if (requires_field_type) {
            error("expected a type after struct field name list");
          }
        }
      } else {
        error("expected a field declaration");
        recoverTo({TokenKind::Semicolon, TokenKind::RightBrace, TokenKind::EndOfFile});
      }
      if (at(TokenKind::StringLiteral))
        advance();
      if (!at(TokenKind::RightBrace) && !consume(TokenKind::Semicolon)) {
        error("expected semicolon or newline after struct field");
        recoverTo({TokenKind::Semicolon, TokenKind::RightBrace, TokenKind::EndOfFile});
        static_cast<void>(consume(TokenKind::Semicolon));
      }
      ensureProgress(before);
    }
    expect(TokenKind::RightBrace, "'}' to close struct type");
    leaveNesting();
  }

  void parseInterfaceType() {
    NodeScope interface(*this, SyntaxKind::InterfaceType);
    advance();
    if (!expect(TokenKind::LeftBrace, "'{' after 'interface'"))
      return;
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return;
    }
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      if (consume(TokenKind::Semicolon))
        continue;
      const std::size_t before = index_;
      NodeScope element(*this, SyntaxKind::InterfaceElem);
      if (at(TokenKind::Identifier) && peek() == TokenKind::LeftParen) {
        advance();
        parseSignature();
      } else {
        parseTypeElement();
      }
      if (!at(TokenKind::RightBrace) && !consume(TokenKind::Semicolon)) {
        error("expected semicolon or newline after interface element");
        recoverTo({TokenKind::Semicolon, TokenKind::RightBrace, TokenKind::EndOfFile});
        static_cast<void>(consume(TokenKind::Semicolon));
      }
      ensureProgress(before);
    }
    expect(TokenKind::RightBrace, "'}' to close interface type");
    leaveNesting();
  }

  void parseTypeElement() {
    static_cast<void>(consume(TokenKind::Tilde));
    parseType();
    while (consume(TokenKind::Pipe)) {
      static_cast<void>(consume(TokenKind::Tilde));
      parseType();
    }
  }

  [[nodiscard]] ExpressionListResult
  parseExpressionList(bool allow_trailing_comma = false) {
    NodeScope list(*this, SyntaxKind::ExpressionList);
    std::size_t count = 1;
    const ExpressionForm first_form = parseExpression().form;
    while (consume(TokenKind::Comma)) {
      if (!isExpressionStart(currentKind())) {
        if (allow_trailing_comma)
          return ExpressionListResult{count,
                                      count == 1 ? first_form : ExpressionForm::Other};
        error("expected expression after ','");
        break;
      }
      parseExpression();
      ++count;
    }
    return ExpressionListResult{count, count == 1 ? first_form : ExpressionForm::Other};
  }

  ExpressionResult parseExpression() {
    NodeScope expression(*this, SyntaxKind::Expression);
    return parseBinaryExpression(1);
  }

  ExpressionResult parseBinaryExpression(int minimum_precedence) {
    ExpressionResult result = parseUnaryExpression();
    while (binaryPrecedence(currentKind()) >= minimum_precedence) {
      const int precedence = binaryPrecedence(currentKind());
      NodeScope binary(*this, SyntaxKind::BinaryExpr);
      advance();
      parseBinaryExpression(precedence + 1);
      result.form = ExpressionForm::Other;
      result.channel_chain.clear();
    }
    return result;
  }

  ExpressionResult parseUnaryExpression() {
    if (!isUnaryOperator(currentKind())) {
      return parsePrimaryExpression();
    }
    NodeScope unary(*this, SyntaxKind::UnaryExpr);
    if (!enterNesting()) {
      advance();
      return {};
    }
    const TokenKind unary_operator = currentKind();
    advance();
    ExpressionResult operand = parseUnaryExpression();
    leaveNesting();
    if (unary_operator != TokenKind::Arrow || operand.channel_chain.empty())
      return {};

    bool reassociated = false;
    for (ChannelDirection &direction : operand.channel_chain) {
      if (direction == ChannelDirection::ReceiveOnly) {
        error("expected 'chan' after receive arrow in channel type");
        return {};
      }
      if (direction == ChannelDirection::Bidirectional) {
        direction = ChannelDirection::SendOnly;
        reassociated = true;
        break;
      }
    }
    if (!reassociated) {
      error("receive arrow requires a bidirectional channel type");
      return {};
    }
    operand.form = ExpressionForm::Other;
    return operand;
  }

  ExpressionResult parsePrimaryExpression() {
    const std::size_t before = index_;
    const bool unambiguous_composite_type =
        at(TokenKind::LeftBracket) || at(TokenKind::KeywordMap) || at(TokenKind::KeywordStruct);
    bool composite_candidate = at(TokenKind::Identifier) || unambiguous_composite_type;
    bool consumed_composite_literal = false;
    ExpressionResult result;
    if (at(TokenKind::Identifier)) {
      NodeScope identifier(*this, SyntaxKind::IdentifierExpr);
      advance();
    } else if (isBasicLiteral(currentKind())) {
      NodeScope literal(*this, SyntaxKind::BasicLiteralExpr);
      advance();
    } else if (at(TokenKind::LeftParen)) {
      NodeScope paren(*this, SyntaxKind::ParenExpr);
      advance();
      if (!enterNesting()) {
        skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
        return {};
      }
      const bool old_composite = allow_composite_literal_;
      allow_composite_literal_ = true;
      parseExpression();
      allow_composite_literal_ = old_composite;
      expect(TokenKind::RightParen, "')' to close expression");
      leaveNesting();
    } else if (at(TokenKind::KeywordFunc)) {
      NodeScope function(*this, SyntaxKind::FunctionLiteralExpr);
      advance();
      parseSignature();
      if (at(TokenKind::LeftBrace))
        parseBlock();
    } else if (isTypeStart(currentKind())) {
      TypeForm type = parseType();
      result.channel_chain = std::move(type.channel_chain);
    } else {
      NodeScope invalid(*this, SyntaxKind::Error);
      error("expected an operand");
      if (!isExpressionBoundary(currentKind()))
        advance();
      return {};
    }

    while (true) {
      if (consume(TokenKind::Dot)) {
        if (consume(TokenKind::LeftParen)) {
          NodeScope assertion(*this, SyntaxKind::TypeAssertionExpr);
          if (!consume(TokenKind::KeywordType))
            parseType();
          else
            result.form = ExpressionForm::TypeSwitchGuard;
          expect(TokenKind::RightParen, "')' to close type assertion");
          composite_candidate = false;
          result.channel_chain.clear();
        } else {
          NodeScope selector(*this, SyntaxKind::SelectorExpr);
          expect(TokenKind::Identifier, "a selector name");
          result.form = ExpressionForm::Other;
          result.channel_chain.clear();
        }
      } else if (at(TokenKind::LeftBracket)) {
        parseIndexOrSlice();
        result.form = ExpressionForm::Other;
        result.channel_chain.clear();
      } else if (at(TokenKind::LeftParen)) {
        parseArguments();
        result.form = ExpressionForm::Call;
        result.channel_chain.clear();
        composite_candidate = false;
      } else if (!consumed_composite_literal && at(TokenKind::LeftBrace) && composite_candidate &&
                 (allow_composite_literal_ || unambiguous_composite_type)) {
        parseCompositeLiteral();
        consumed_composite_literal = true;
        result.form = ExpressionForm::Other;
        result.channel_chain.clear();
      } else {
        break;
      }
    }
    ensureProgress(before);
    return result;
  }

  [[nodiscard]] bool isExpressionBoundary(TokenKind kind) const noexcept {
    return kind == TokenKind::Comma || kind == TokenKind::Semicolon || kind == TokenKind::Colon ||
           kind == TokenKind::RightParen || kind == TokenKind::RightBracket ||
           kind == TokenKind::RightBrace || kind == TokenKind::EndOfFile ||
           isAssignmentOperator(kind) || kind == TokenKind::PlusPlus ||
           kind == TokenKind::MinusMinus;
  }

  void parseIndexOrSlice() {
    const std::size_t start = index_;
    advance();
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBracket, TokenKind::RightBracket);
      return;
    }
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = true;
    bool slice = false;
    bool saw_type_argument_comma = false;
    if (at(TokenKind::RightBracket)) {
      error("empty index or type argument list");
    } else if (!at(TokenKind::Colon)) {
      parseExpression();
      if (consume(TokenKind::Comma)) {
        saw_type_argument_comma = true;
        while (!at(TokenKind::RightBracket) && !at(TokenKind::EndOfFile)) {
          parseType();
          if (!consume(TokenKind::Comma))
            break;
        }
      }
    }
    if (consume(TokenKind::Colon)) {
      slice = true;
      if (saw_type_argument_comma)
        error("slice expression permits at most one low index");
      bool has_middle_index = false;
      if (!at(TokenKind::Colon) && !at(TokenKind::RightBracket)) {
        parseExpression();
        has_middle_index = true;
      }
      if (consume(TokenKind::Colon)) {
        if (!has_middle_index)
          error("three-index slice requires a middle index");
        if (!at(TokenKind::RightBracket))
          parseExpression();
        else
          error("three-index slice requires a final index");
      }
    }
    expect(TokenKind::RightBracket, "']' to close index, slice, or type arguments");
    allow_composite_literal_ = old_composite;
    leaveNesting();
    // The node is intentionally appended after parsing so its complete token
    // range records the ambiguous bracket form for Book 3 classification.
    const auto marker = builder_.start(slice ? SyntaxKind::SliceExpr : SyntaxKind::IndexExpr,
                                       static_cast<std::uint32_t>(start));
    static_cast<void>(marker);
    builder_.finish(static_cast<std::uint32_t>(index_));
  }

  void parseArguments() {
    NodeScope call(*this, SyntaxKind::CallExpr);
    advance();
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftParen, TokenKind::RightParen);
      return;
    }
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = true;
    if (!at(TokenKind::RightParen)) {
      static_cast<void>(parseExpressionList(true));
      static_cast<void>(consume(TokenKind::Ellipsis));
      static_cast<void>(consume(TokenKind::Comma));
    }
    expect(TokenKind::RightParen, "')' to close arguments");
    allow_composite_literal_ = old_composite;
    leaveNesting();
  }

  void parseCompositeLiteral() {
    NodeScope literal(*this, SyntaxKind::CompositeLiteralExpr);
    advance();
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return;
    }
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = true;
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      const std::size_t before = index_;
      if (at(TokenKind::LeftBrace))
        parseCompositeLiteral();
      else
        parseExpression();
      if (consume(TokenKind::Colon)) {
        NodeScope key_value(*this, SyntaxKind::KeyValueExpr);
        if (at(TokenKind::LeftBrace))
          parseCompositeLiteral();
        else
          parseExpression();
      }
      ensureProgress(before);
      if (!consume(TokenKind::Comma))
        break;
    }
    expect(TokenKind::RightBrace, "'}' to close composite literal");
    allow_composite_literal_ = old_composite;
    leaveNesting();
  }

  void parseBlock() {
    NodeScope block(*this, SyntaxKind::BlockStmt);
    if (!expect(TokenKind::LeftBrace, "'{' to start block"))
      return;
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return;
    }
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      if (consume(TokenKind::Semicolon)) {
        NodeScope empty(*this, SyntaxKind::EmptyStmt);
        continue;
      }
      const std::size_t before = index_;
      parseStatement();
      if (!at(TokenKind::RightBrace) && !at(TokenKind::KeywordCase) &&
          !at(TokenKind::KeywordDefault) && !consume(TokenKind::Semicolon)) {
        error("expected semicolon, newline, or '}' after statement");
        recoverTo({TokenKind::Semicolon, TokenKind::RightBrace, TokenKind::KeywordCase,
                   TokenKind::KeywordDefault, TokenKind::EndOfFile});
        static_cast<void>(consume(TokenKind::Semicolon));
      }
      ensureProgress(before);
    }
    expect(TokenKind::RightBrace, "'}' to close block");
    leaveNesting();
  }

  void parseStatement() {
    switch (currentKind()) {
    case TokenKind::KeywordConst: {
      NodeScope node(*this, SyntaxKind::DeclStmt);
      parseConstDecl();
    }
      return;
    case TokenKind::KeywordType: {
      NodeScope node(*this, SyntaxKind::DeclStmt);
      parseTypeDecl();
    }
      return;
    case TokenKind::KeywordVar: {
      NodeScope node(*this, SyntaxKind::DeclStmt);
      parseVarDecl();
    }
      return;
    case TokenKind::LeftBrace:
      parseBlock();
      return;
    case TokenKind::KeywordReturn:
      parseReturnStmt();
      return;
    case TokenKind::KeywordBreak:
    case TokenKind::KeywordContinue:
    case TokenKind::KeywordGoto:
    case TokenKind::KeywordFallthrough:
      parseBranchStmt();
      return;
    case TokenKind::KeywordGo:
      parseCallStmt(SyntaxKind::GoStmt);
      return;
    case TokenKind::KeywordDefer:
      parseCallStmt(SyntaxKind::DeferStmt);
      return;
    case TokenKind::KeywordIf:
      parseIfStmt();
      return;
    case TokenKind::KeywordFor:
      parseForStmt();
      return;
    case TokenKind::KeywordSwitch:
      parseSwitchStmt();
      return;
    case TokenKind::KeywordSelect:
      parseSelectStmt();
      return;
    default:
      break;
    }
    if (at(TokenKind::Identifier) && peek() == TokenKind::Colon) {
      NodeScope label(*this, SyntaxKind::LabeledStmt);
      advance();
      advance();
      if (at(TokenKind::Semicolon) || at(TokenKind::RightBrace)) {
        NodeScope empty(*this, SyntaxKind::EmptyStmt);
      } else {
        parseStatement();
      }
      return;
    }
    if (isExpressionStart(currentKind())) {
      static_cast<void>(parseSimpleStmt(false));
      return;
    }
    NodeScope invalid(*this, SyntaxKind::Error);
    error("expected a statement");
    advance();
  }

  enum class SimpleStmtForm : std::uint8_t {
    Expression,
    ExpressionList,
    Assignment,
    ShortVarDecl,
    Range,
    Send,
    IncDec,
  };

  [[nodiscard]] SimpleStmtForm parseSimpleStmt(bool allow_range) {
    const std::size_t begin = index_;
    if (allow_range && consume(TokenKind::KeywordRange)) {
      NodeScope range(*this, SyntaxKind::RangeClause);
      parseExpression();
      return SimpleStmtForm::Range;
    }
    last_simple_stmt_is_type_switch_guard_ = false;
    const ExpressionListResult left = parseExpressionList();
    if (left.count != 1 && !isAssignmentOperator(currentKind()))
      error("simple statement requires exactly one expression");
    if (at(TokenKind::Arrow)) {
      NodeScope send(*this, SyntaxKind::SendStmt);
      advance();
      parseExpression();
      return SimpleStmtForm::Send;
    } else if (at(TokenKind::PlusPlus) || at(TokenKind::MinusMinus)) {
      NodeScope increment(*this, SyntaxKind::IncDecStmt);
      advance();
      return SimpleStmtForm::IncDec;
    } else if (isAssignmentOperator(currentKind())) {
      const TokenKind assignment = currentKind();
      NodeScope assign(*this, assignment == TokenKind::Define ? SyntaxKind::ShortVarDeclStmt
                                                              : SyntaxKind::AssignmentStmt);
      advance();
      if (allow_range && consume(TokenKind::KeywordRange)) {
        NodeScope range(*this, SyntaxKind::RangeClause);
        if (assignment != TokenKind::Assign && assignment != TokenKind::Define)
          error("range clause requires '=' or ':='");
        if (left.count > 2)
          error("range clause permits at most two iteration variables");
        parseExpression();
        return SimpleStmtForm::Range;
      } else {
        const ExpressionListResult right = parseExpressionList();
        last_simple_stmt_is_type_switch_guard_ =
            assignment == TokenKind::Define && left.count == 1 && right.count == 1 &&
            right.only_form == ExpressionForm::TypeSwitchGuard;
      }
      return assignment == TokenKind::Define ? SimpleStmtForm::ShortVarDecl
                                             : SimpleStmtForm::Assignment;
    } else {
      const auto expression =
          builder_.start(SyntaxKind::ExprStmt, static_cast<std::uint32_t>(begin));
      static_cast<void>(expression);
      builder_.finish(static_cast<std::uint32_t>(index_));
      last_simple_stmt_is_type_switch_guard_ =
          left.count == 1 && left.only_form == ExpressionForm::TypeSwitchGuard;
      return left.count == 1 ? SimpleStmtForm::Expression : SimpleStmtForm::ExpressionList;
    }
  }

  void parseReturnStmt() {
    NodeScope statement(*this, SyntaxKind::ReturnStmt);
    advance();
    if (isExpressionStart(currentKind()))
      static_cast<void>(parseExpressionList());
  }

  void parseBranchStmt() {
    NodeScope statement(*this, SyntaxKind::BranchStmt);
    const TokenKind keyword = currentKind();
    advance();
    if ((keyword == TokenKind::KeywordBreak || keyword == TokenKind::KeywordContinue ||
         keyword == TokenKind::KeywordGoto) &&
        at(TokenKind::Identifier)) {
      advance();
    }
  }

  void parseCallStmt(SyntaxKind kind) {
    NodeScope statement(*this, kind);
    advance();
    if (parseExpression().form != ExpressionForm::Call)
      error("go/defer statement requires a function or method call");
  }

  void parseIfStmt() {
    NodeScope statement(*this, SyntaxKind::IfStmt);
    advance();
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = false;
    if (consume(TokenKind::Semicolon)) {
      parseExpression();
    } else {
      const SimpleStmtForm first = parseSimpleStmt(false);
      if (consume(TokenKind::Semicolon)) {
        parseExpression();
      } else if (first != SimpleStmtForm::Expression) {
        error("if condition must be an expression");
      }
    }
    allow_composite_literal_ = old_composite;
    parseBlock();
    if (consume(TokenKind::KeywordElse)) {
      if (at(TokenKind::KeywordIf))
        parseIfStmt();
      else
        parseBlock();
    }
  }

  void parseForStmt() {
    NodeScope statement(*this, SyntaxKind::ForStmt);
    advance();
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = false;
    if (!at(TokenKind::LeftBrace)) {
      if (consume(TokenKind::Semicolon)) {
        if (!at(TokenKind::Semicolon))
          parseExpression();
        expect(TokenKind::Semicolon, "';' in for clause");
        if (!at(TokenKind::LeftBrace))
          static_cast<void>(parseSimpleStmt(false));
      } else if (at(TokenKind::KeywordRange)) {
        NodeScope range(*this, SyntaxKind::RangeClause);
        advance();
        parseExpression();
      } else {
        const SimpleStmtForm first = parseSimpleStmt(true);
        if (first == SimpleStmtForm::Range) {
          if (at(TokenKind::Semicolon))
            error("range clause must be followed directly by its block");
        } else if (consume(TokenKind::Semicolon)) {
          if (!at(TokenKind::Semicolon))
            parseExpression();
          expect(TokenKind::Semicolon, "';' in for clause");
          if (!at(TokenKind::LeftBrace))
            static_cast<void>(parseSimpleStmt(false));
        } else if (first != SimpleStmtForm::Expression) {
          error("for condition must be an expression or range clause");
        }
      }
    }
    allow_composite_literal_ = old_composite;
    parseBlock();
  }

  void parseSwitchStmt() {
    const bool type_switch = looksLikeTypeSwitch();
    NodeScope statement(*this, type_switch ? SyntaxKind::TypeSwitchStmt : SyntaxKind::SwitchStmt);
    advance();
    const bool old_composite = allow_composite_literal_;
    allow_composite_literal_ = false;
    if (!at(TokenKind::LeftBrace)) {
      if (consume(TokenKind::Semicolon)) {
        if (!at(TokenKind::LeftBrace)) {
          const SimpleStmtForm guard = parseSimpleStmt(false);
          if ((!type_switch && guard != SimpleStmtForm::Expression) ||
              (type_switch && !last_simple_stmt_is_type_switch_guard_)) {
            error("switch guard must be an expression or type switch guard");
          }
        }
      } else {
        const SimpleStmtForm first = parseSimpleStmt(false);
        if (consume(TokenKind::Semicolon)) {
          if (!at(TokenKind::LeftBrace)) {
            const SimpleStmtForm guard = parseSimpleStmt(false);
            if ((!type_switch && guard != SimpleStmtForm::Expression) ||
                (type_switch && !last_simple_stmt_is_type_switch_guard_)) {
              error("switch guard must be an expression or type switch guard");
            }
          }
        } else if ((!type_switch && first != SimpleStmtForm::Expression) ||
                   (type_switch && !last_simple_stmt_is_type_switch_guard_)) {
          error("switch guard must be an expression or type switch guard");
        }
      }
    }
    allow_composite_literal_ = old_composite;
    if (!expect(TokenKind::LeftBrace, "'{' to start switch"))
      return;
    parseCaseClauses(false);
    expect(TokenKind::RightBrace, "'}' to close switch");
  }

  void parseSelectStmt() {
    NodeScope statement(*this, SyntaxKind::SelectStmt);
    advance();
    if (!expect(TokenKind::LeftBrace, "'{' to start select"))
      return;
    parseCaseClauses(true);
    expect(TokenKind::RightBrace, "'}' to close select");
  }

  void parseCaseClauses(bool communication) {
    if (!enterNesting()) {
      skipBalanced(TokenKind::LeftBrace, TokenKind::RightBrace);
      return;
    }
    while (!at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
      while (consume(TokenKind::Semicolon)) {
      }
      if (at(TokenKind::RightBrace))
        break;
      NodeScope clause(*this, communication ? SyntaxKind::CommClause : SyntaxKind::CaseClause);
      if (consume(TokenKind::KeywordCase)) {
        if (communication)
          static_cast<void>(parseSimpleStmt(false));
        else
          static_cast<void>(parseExpressionList());
      } else if (!consume(TokenKind::KeywordDefault)) {
        error("expected 'case' or 'default'");
        recoverTo({TokenKind::KeywordCase, TokenKind::KeywordDefault, TokenKind::RightBrace,
                   TokenKind::EndOfFile});
        continue;
      }
      expect(TokenKind::Colon, "':' after case");
      while (!at(TokenKind::KeywordCase) && !at(TokenKind::KeywordDefault) &&
             !at(TokenKind::RightBrace) && !at(TokenKind::EndOfFile)) {
        if (consume(TokenKind::Semicolon))
          continue;
        const std::size_t before = index_;
        parseStatement();
        if (!at(TokenKind::KeywordCase) && !at(TokenKind::KeywordDefault) &&
            !at(TokenKind::RightBrace))
          static_cast<void>(consume(TokenKind::Semicolon));
        ensureProgress(before);
      }
    }
    leaveNesting();
  }

  ArrayRef<Token> tokens_;
  DiagnosticEngine &diagnostics_;
  ParserOptions options_;
  SyntaxTreeBuilder builder_;
  std::size_t index_ = 0;
  std::optional<std::size_t> last_error_index_;
  std::uint32_t syntax_errors_ = 0;
  std::uint32_t nesting_ = 0;
  bool nesting_limit_reported_ = false;
  bool allow_composite_literal_ = true;
  bool last_simple_stmt_is_type_switch_guard_ = false;
};

void emitFailure(DiagnosticEngine &diagnostics, DiagnosticDefinition definition,
                 std::string_view message, std::optional<SourceSpan> span) {
  auto diagnostic = diagnostics.report(definition, std::string(message));
  if (span.has_value())
    static_cast<void>(diagnostic.setPrimary(*span));
  static_cast<void>(diagnostic.emit());
}

SyntaxParseResult failure(DiagnosticEngine &diagnostics, ParseFailureCode code, std::string message,
                          std::optional<SourceSpan> span = std::nullopt) {
  emitFailure(diagnostics,
              code == ParseFailureCode::ResourceLimit ? diag::parseResourceLimit
                                                      : diag::parseInvalidInput,
              message, span);
  return SyntaxParseResult::failure(ParseFailure{code, std::move(message)});
}

} // namespace

SyntaxParseResult SyntaxParser::parse(const lex::TokenBuffer &buffer, const SourceManager &sources,
                                      DiagnosticEngine &diagnostics, ParserOptions options) {
  const auto tokens = buffer.tokens();
  if (!buffer.isComplete() || buffer.hadErrors() || tokens.empty()) {
    return failure(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                   "syntax parser requires a complete TokenBuffer without lexical errors",
                   tokens.empty() ? std::nullopt
                                  : std::optional<SourceSpan>(tokens.front().span()));
  }
  if (diagnostics.stopped()) {
    return failure(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                   "syntax parser requires an active DiagnosticEngine", tokens.front().span());
  }
  if (options.max_nesting == 0 || options.max_nesting > kMaximumParserNesting) {
    return failure(diagnostics, ParseFailureCode::ResourceLimit,
                   "syntax parser max_nesting must be between 1 and " +
                       std::to_string(kMaximumParserNesting),
                   tokens.front().span());
  }
  if (buffer.file().isInvalid() || tokens.back().kind() != TokenKind::EndOfFile) {
    return failure(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                   "syntax parser TokenBuffer must end in EOF", tokens.back().span());
  }
  SourceLocation previous_end;
  for (std::size_t index = 0; index < tokens.size(); ++index) {
    const SourceSpan span = tokens[index].span();
    if (!span.isValid() || span.begin().file() != buffer.file() ||
        span.end().file() != buffer.file() ||
        (previous_end.isValid() && previous_end.offset() > span.begin().offset()) ||
        !sources.slice(span) ||
        (tokens[index].kind() == TokenKind::EndOfFile && index + 1 != tokens.size())) {
      return failure(diagnostics, ParseFailureCode::InvalidTokenBuffer,
                     "syntax parser TokenBuffer has invalid token ordering", span);
    }
    previous_end = span.end();
  }

  try {
    return SyntaxParseResult::success(
        SyntaxParserImpl(buffer, sources, diagnostics, options).run());
  } catch (const std::bad_alloc &) {
    return failure(diagnostics, ParseFailureCode::ResourceLimit,
                   "syntax parser memory allocation failed", tokens.front().span());
  } catch (const std::length_error &error) {
    return failure(diagnostics, ParseFailureCode::ResourceLimit,
                   "syntax parser resource limit exceeded: " + std::string(error.what()),
                   tokens.front().span());
  }
}

} // namespace lions::parse
