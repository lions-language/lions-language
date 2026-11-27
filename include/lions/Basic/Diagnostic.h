// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_DIAGNOSTIC_H
#define LIONS_BASIC_DIAGNOSTIC_H

#include "lions/Basic/SourceManager.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace lions {

class DiagnosticID final {
public:
  explicit constexpr DiagnosticID(std::uint32_t value = 0) noexcept : value_(value) {}

  [[nodiscard]] constexpr bool isValid() const noexcept { return value_ != 0; }
  [[nodiscard]] constexpr std::uint32_t value() const noexcept { return value_; }

  friend constexpr bool operator==(DiagnosticID, DiagnosticID) noexcept = default;

private:
  std::uint32_t value_;
};

enum class DiagnosticSeverity : std::uint8_t {
  Note,
  Remark,
  Warning,
  Error,
  Fatal,
};

[[nodiscard]] std::string_view diagnosticSeverityName(DiagnosticSeverity severity) noexcept;

struct DiagnosticDefinition final {
  DiagnosticID id;
  DiagnosticSeverity severity;
  std::string_view code;

  [[nodiscard]] constexpr bool isValid() const noexcept { return id.isValid() && !code.empty(); }
};

enum class DiagnosticColorMode : std::uint8_t {
  Auto,
  Always,
  Never,
};

[[nodiscard]] std::string_view diagnosticColorModeName(DiagnosticColorMode mode) noexcept;

struct DiagnosticOptions final {
  // Zero disables the error limit, matching the Go compiler's -e behavior.
  std::uint32_t error_limit = 10;
  DiagnosticColorMode color = DiagnosticColorMode::Auto;
  std::uint32_t tab_width = 8;
};

enum class FixItApplicability : std::uint8_t {
  MachineApplicable,
  MaybeIncorrect,
  HasPlaceholders,
  Unspecified,
};

[[nodiscard]] std::string_view fixItApplicabilityName(FixItApplicability applicability) noexcept;

struct DiagnosticLabel final {
  SourceSpan span;
  std::string message;
};

struct DiagnosticNote final {
  std::optional<SourceSpan> span;
  std::string message;
};

struct FixIt final {
  SourceSpan span;
  std::string replacement;
  FixItApplicability applicability;
};

struct Diagnostic final {
  DiagnosticID id;
  DiagnosticSeverity severity;
  std::string code;
  std::string message;
  std::optional<DiagnosticLabel> primary;
  std::vector<DiagnosticLabel> secondary;
  std::vector<DiagnosticNote> notes;
  std::vector<FixIt> fixits;
};

class DiagnosticConsumer {
public:
  virtual ~DiagnosticConsumer();
  virtual void handle(const Diagnostic &diagnostic, const SourceManager &sources) = 0;
};

class RecordingDiagnosticConsumer final : public DiagnosticConsumer {
public:
  void handle(const Diagnostic &diagnostic, const SourceManager &sources) override;

  [[nodiscard]] const std::vector<Diagnostic> &diagnostics() const noexcept { return diagnostics_; }
  void clear() noexcept { diagnostics_.clear(); }

private:
  std::vector<Diagnostic> diagnostics_;
};

class DiagnosticEngine;

class DiagnosticBuilder final {
public:
  DiagnosticBuilder(const DiagnosticBuilder &) = delete;
  DiagnosticBuilder &operator=(const DiagnosticBuilder &) = delete;
  DiagnosticBuilder(DiagnosticBuilder &&other) noexcept;
  DiagnosticBuilder &operator=(DiagnosticBuilder &&) = delete;
  ~DiagnosticBuilder();

  [[nodiscard]] bool setPrimary(SourceSpan span, std::string message = {});
  [[nodiscard]] bool addSecondary(SourceSpan span, std::string message);
  void addNote(std::string message);
  [[nodiscard]] bool addNoteAt(SourceSpan span, std::string message);
  [[nodiscard]] bool addFixIt(SourceSpan span, std::string replacement,
                              FixItApplicability applicability);

  // Returns true when the consumer received the diagnostic. A builder emits at
  // destruction if emit() was not called explicitly.
  [[nodiscard]] bool emit();

private:
  friend class DiagnosticEngine;
  DiagnosticBuilder(DiagnosticEngine &engine, Diagnostic diagnostic);

  DiagnosticEngine *engine_;
  Diagnostic diagnostic_;
  bool active_ = true;
};

class DiagnosticEngine final {
public:
  DiagnosticEngine(SourceManager &sources, DiagnosticConsumer &consumer,
                   DiagnosticOptions options = {});

  DiagnosticEngine(const DiagnosticEngine &) = delete;
  DiagnosticEngine(DiagnosticEngine &&) = delete;
  DiagnosticEngine &operator=(const DiagnosticEngine &) = delete;
  DiagnosticEngine &operator=(DiagnosticEngine &&) = delete;

  [[nodiscard]] DiagnosticBuilder report(DiagnosticDefinition definition, std::string message);

  [[nodiscard]] const DiagnosticOptions &options() const noexcept { return options_; }
  [[nodiscard]] bool hadError() const noexcept { return error_count_ != 0; }
  [[nodiscard]] bool fatalOccurred() const noexcept { return fatal_occurred_; }
  [[nodiscard]] bool stopped() const noexcept { return stopped_; }
  [[nodiscard]] std::uint32_t emittedCount() const noexcept { return emitted_count_; }
  [[nodiscard]] std::uint32_t warningCount() const noexcept { return warning_count_; }
  [[nodiscard]] std::uint32_t errorCount() const noexcept { return error_count_; }
  [[nodiscard]] std::uint32_t suppressedCount() const noexcept { return suppressed_count_; }

private:
  friend class DiagnosticBuilder;

  struct RegisteredDefinition final {
    DiagnosticSeverity severity;
    std::string code;
  };

  [[nodiscard]] bool emit(Diagnostic diagnostic);
  void deliver(Diagnostic diagnostic);
  void emitTooManyErrors();
  [[nodiscard]] Diagnostic makeDiagnostic(DiagnosticDefinition definition,
                                          std::string message) const;

  SourceManager &sources_;
  DiagnosticConsumer &consumer_;
  DiagnosticOptions options_;
  std::unordered_map<std::uint32_t, RegisteredDefinition> definitions_;
  std::unordered_map<std::string, std::uint32_t> definition_codes_;
  std::uint32_t emitted_count_ = 0;
  std::uint32_t warning_count_ = 0;
  std::uint32_t error_count_ = 0;
  std::uint32_t suppressed_count_ = 0;
  bool fatal_occurred_ = false;
  bool stopped_ = false;
};

namespace diag {

inline constexpr DiagnosticDefinition tooManyErrors{DiagnosticID(1), DiagnosticSeverity::Fatal,
                                                    "too-many-errors"};
inline constexpr DiagnosticDefinition identityConflict{DiagnosticID(2), DiagnosticSeverity::Fatal,
                                                       "diagnostic-identity-conflict"};

inline constexpr DiagnosticDefinition sourceFileOpenFailed{
    DiagnosticID(1001), DiagnosticSeverity::Error, "source-file-open-failed"};
inline constexpr DiagnosticDefinition sourceFileReadFailed{
    DiagnosticID(1002), DiagnosticSeverity::Error, "source-file-read-failed"};
inline constexpr DiagnosticDefinition sourceResourceLimit{
    DiagnosticID(1003), DiagnosticSeverity::Error, "source-resource-limit"};
inline constexpr DiagnosticDefinition sourceInvalidInput{
    DiagnosticID(1004), DiagnosticSeverity::Error, "source-invalid-input"};

inline constexpr DiagnosticDefinition lexInvalidCharacter{
    DiagnosticID(2001), DiagnosticSeverity::Error, "lex-invalid-character"};
inline constexpr DiagnosticDefinition lexUnterminatedBlockComment{
    DiagnosticID(2002), DiagnosticSeverity::Error, "lex-unterminated-block-comment"};
inline constexpr DiagnosticDefinition lexUnsupportedToken{
    DiagnosticID(2003), DiagnosticSeverity::Error, "lex-unsupported-token"};
inline constexpr DiagnosticDefinition lexInvalidUTF8{DiagnosticID(2004), DiagnosticSeverity::Error,
                                                     "lex-invalid-utf8"};
inline constexpr DiagnosticDefinition lexMisplacedBOM{DiagnosticID(2005), DiagnosticSeverity::Error,
                                                      "lex-misplaced-bom"};
inline constexpr DiagnosticDefinition lexInvalidIdentifierCharacter{
    DiagnosticID(2006), DiagnosticSeverity::Error, "lex-invalid-identifier-character"};
inline constexpr DiagnosticDefinition lexInvalidNumericLiteral{
    DiagnosticID(2007), DiagnosticSeverity::Error, "lex-invalid-numeric-literal"};
inline constexpr DiagnosticDefinition lexInvalidLiteral{
    DiagnosticID(2008), DiagnosticSeverity::Error, "lex-invalid-literal"};
inline constexpr DiagnosticDefinition lexInvalidEscape{
    DiagnosticID(2009), DiagnosticSeverity::Error, "lex-invalid-escape"};
inline constexpr DiagnosticDefinition lexInvalidDirective{
    DiagnosticID(2010), DiagnosticSeverity::Error, "lex-invalid-directive"};

inline constexpr DiagnosticDefinition parseExpectedToken{
    DiagnosticID(3001), DiagnosticSeverity::Error, "parse-expected-token"};
inline constexpr DiagnosticDefinition parseUnexpectedToken{
    DiagnosticID(3002), DiagnosticSeverity::Error, "parse-unexpected-token"};
inline constexpr DiagnosticDefinition parseNestingLimit{
    DiagnosticID(3003), DiagnosticSeverity::Error, "parse-nesting-limit"};
inline constexpr DiagnosticDefinition parseResourceLimit{
    DiagnosticID(3004), DiagnosticSeverity::Error, "parse-resource-limit"};
inline constexpr DiagnosticDefinition parseInvalidInput{
    DiagnosticID(3005), DiagnosticSeverity::Error, "parse-invalid-input"};

inline constexpr DiagnosticDefinition semaUndefinedName{
    DiagnosticID(4001), DiagnosticSeverity::Error, "sema-undefined-name"};
inline constexpr DiagnosticDefinition semaDuplicateName{
    DiagnosticID(4002), DiagnosticSeverity::Error, "sema-duplicate-name"};
inline constexpr DiagnosticDefinition semaUnknownType{DiagnosticID(4003), DiagnosticSeverity::Error,
                                                      "sema-unknown-type"};
inline constexpr DiagnosticDefinition semaTypeMismatch{
    DiagnosticID(4004), DiagnosticSeverity::Error, "sema-type-mismatch"};
inline constexpr DiagnosticDefinition semaInvalidOperand{
    DiagnosticID(4005), DiagnosticSeverity::Error, "sema-invalid-operand"};
inline constexpr DiagnosticDefinition semaInvalidCall{DiagnosticID(4006), DiagnosticSeverity::Error,
                                                      "sema-invalid-call"};
inline constexpr DiagnosticDefinition semaInvalidReturn{
    DiagnosticID(4007), DiagnosticSeverity::Error, "sema-invalid-return"};
inline constexpr DiagnosticDefinition semaMissingReturn{
    DiagnosticID(4008), DiagnosticSeverity::Error, "sema-missing-return"};
inline constexpr DiagnosticDefinition semaInvalidAssignment{
    DiagnosticID(4009), DiagnosticSeverity::Error, "sema-invalid-assignment"};
inline constexpr DiagnosticDefinition semaInvalidMain{DiagnosticID(4010), DiagnosticSeverity::Error,
                                                      "sema-invalid-main"};
inline constexpr DiagnosticDefinition semaIntegerOverflow{
    DiagnosticID(4011), DiagnosticSeverity::Error, "sema-integer-overflow"};
inline constexpr DiagnosticDefinition semaInvalidInput{
    DiagnosticID(4012), DiagnosticSeverity::Error, "sema-invalid-input"};

inline constexpr DiagnosticDefinition hirLoweringFailed{
    DiagnosticID(5001), DiagnosticSeverity::Error, "hir-lowering-failed"};
inline constexpr DiagnosticDefinition mirLoweringFailed{
    DiagnosticID(5002), DiagnosticSeverity::Error, "mir-lowering-failed"};
inline constexpr DiagnosticDefinition mirVerificationFailed{
    DiagnosticID(5003), DiagnosticSeverity::Error, "mir-verification-failed"};

inline constexpr DiagnosticDefinition codegenTargetFailed{
    DiagnosticID(6001), DiagnosticSeverity::Error, "codegen-target-failed"};
inline constexpr DiagnosticDefinition codegenLLVMVerificationFailed{
    DiagnosticID(6002), DiagnosticSeverity::Error, "codegen-llvm-verification-failed"};
inline constexpr DiagnosticDefinition codegenEmissionFailed{
    DiagnosticID(6003), DiagnosticSeverity::Error, "codegen-emission-failed"};

inline constexpr DiagnosticDefinition frontendInputSetUnsupported{
    DiagnosticID(7001), DiagnosticSeverity::Error, "frontend-input-set-unsupported"};

inline constexpr DiagnosticDefinition pipelineUnavailable{
    DiagnosticID(9001), DiagnosticSeverity::Error, "pipeline-unavailable"};

inline constexpr std::array builtinDefinitions{
    tooManyErrors,         identityConflict,
    sourceFileOpenFailed,  sourceFileReadFailed,
    sourceResourceLimit,   sourceInvalidInput,
    lexInvalidCharacter,   lexUnterminatedBlockComment,
    lexUnsupportedToken,   lexInvalidUTF8,
    lexMisplacedBOM,       lexInvalidIdentifierCharacter,
    lexInvalidNumericLiteral, lexInvalidLiteral,
    lexInvalidEscape,      lexInvalidDirective,
    parseExpectedToken,    parseUnexpectedToken,
    parseNestingLimit,     parseResourceLimit,
    parseInvalidInput,     semaUndefinedName,
    semaDuplicateName,     semaUnknownType,
    semaTypeMismatch,      semaInvalidOperand,
    semaInvalidCall,       semaInvalidReturn,
    semaMissingReturn,     semaInvalidAssignment,
    semaInvalidMain,       semaIntegerOverflow,
    semaInvalidInput,      hirLoweringFailed,
    mirLoweringFailed,     mirVerificationFailed,
    codegenTargetFailed,   codegenLLVMVerificationFailed,
    codegenEmissionFailed, frontendInputSetUnsupported,
    pipelineUnavailable,
};

} // namespace diag

[[nodiscard]] consteval bool builtinDiagnosticDefinitionsAreUnique() {
  for (std::size_t left = 0; left < diag::builtinDefinitions.size(); ++left) {
    for (std::size_t right = left + 1; right < diag::builtinDefinitions.size(); ++right) {
      if (diag::builtinDefinitions[left].id == diag::builtinDefinitions[right].id ||
          diag::builtinDefinitions[left].code == diag::builtinDefinitions[right].code) {
        return false;
      }
    }
  }
  return true;
}

static_assert(sizeof(DiagnosticID) == 4, "DiagnosticID must remain a compact stable identity");
static_assert(builtinDiagnosticDefinitionsAreUnique(),
              "built-in diagnostic IDs and stable codes must be unique");

} // namespace lions

#endif
