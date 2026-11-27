// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_BASIC_ARRAYREF_H
#define LIONS_BASIC_ARRAYREF_H

#include <cassert>
#include <cstddef>

namespace lions {

// A non-owning contiguous read-only view. ArrayRef never extends the lifetime
// of its storage; component APIs use it where the Book 1 host standard library
// does not yet provide std::span.
template <typename Element> class ArrayRef final {
public:
  constexpr ArrayRef() noexcept = default;
  constexpr ArrayRef(const Element *data, std::size_t size) noexcept : data_(data), size_(size) {}

  [[nodiscard]] constexpr const Element *data() const noexcept { return data_; }
  [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }
  [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0; }

  [[nodiscard]] constexpr const Element &operator[](std::size_t index) const noexcept {
    assert(index < size_);
    return data_[index];
  }
  [[nodiscard]] constexpr const Element &front() const noexcept {
    assert(!empty());
    return data_[0];
  }
  [[nodiscard]] constexpr const Element &back() const noexcept {
    assert(!empty());
    return data_[size_ - 1];
  }

  [[nodiscard]] constexpr const Element *begin() const noexcept { return data_; }
  [[nodiscard]] constexpr const Element *end() const noexcept {
    return size_ == 0 ? data_ : data_ + size_;
  }

  [[nodiscard]] constexpr ArrayRef subspan(std::size_t offset, std::size_t count) const noexcept {
    assert(offset <= size_ && count <= size_ - offset);
    if (offset > size_ || count > size_ - offset) {
      return {};
    }
    return ArrayRef(offset == 0 ? data_ : data_ + offset, count);
  }

private:
  const Element *data_ = nullptr;
  std::size_t size_ = 0;
};

} // namespace lions

#endif
