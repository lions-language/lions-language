// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_RESULT_H
#define LIONS_BASIC_RESULT_H

#include <cassert>
#include <type_traits>
#include <utility>
#include <variant>

namespace lions {

template <typename Value, typename Error> class Result final {
  static_assert(!std::is_same_v<Value, Error>, "Result value and error types must be distinct");

public:
  static Result success(Value value) { return Result(std::in_place_index<0>, std::move(value)); }

  static Result failure(Error error) { return Result(std::in_place_index<1>, std::move(error)); }

  [[nodiscard]] bool hasValue() const noexcept { return storage_.index() == 0; }

  explicit operator bool() const noexcept { return hasValue(); }

  [[nodiscard]] Value &value() & noexcept {
    assert(hasValue());
    return *std::get_if<0>(&storage_);
  }

  [[nodiscard]] const Value &value() const & noexcept {
    assert(hasValue());
    return *std::get_if<0>(&storage_);
  }

  [[nodiscard]] Value &&value() && noexcept {
    assert(hasValue());
    return std::move(*std::get_if<0>(&storage_));
  }

  [[nodiscard]] Error &error() & noexcept {
    assert(!hasValue());
    return *std::get_if<1>(&storage_);
  }

  [[nodiscard]] const Error &error() const & noexcept {
    assert(!hasValue());
    return *std::get_if<1>(&storage_);
  }

  [[nodiscard]] Error &&error() && noexcept {
    assert(!hasValue());
    return std::move(*std::get_if<1>(&storage_));
  }

private:
  template <std::size_t Index, typename Element>
  explicit Result(std::in_place_index_t<Index> index, Element &&element)
      : storage_(index, std::forward<Element>(element)) {}

  std::variant<Value, Error> storage_;
};

} // namespace lions

#endif
