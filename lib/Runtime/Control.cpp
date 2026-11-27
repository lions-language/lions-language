// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include "lions/Runtime/Core.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <new>
#include <utility>
#include <vector>

namespace lions::runtime {

class ExecutionContext::Impl final {
public:
  class LanguageFrameStack final {
  public:
    static constexpr std::size_t kInlineFrames = 16;

    [[nodiscard]] bool empty() const noexcept { return inline_size_ == 0; }
    [[nodiscard]] std::size_t size() const noexcept {
      return inline_size_ + overflow_.size();
    }
    [[nodiscard]] std::uint64_t back() const noexcept {
      return overflow_.empty() ? inline_frames_[inline_size_ - 1U] : overflow_.back();
    }
    [[nodiscard]] std::uint64_t operator[](std::size_t index) const noexcept {
      return index < inline_size_ ? inline_frames_[index] : overflow_[index - inline_size_];
    }
    [[nodiscard]] bool contains(std::uint64_t token) const noexcept {
      for (std::size_t index = 0; index < inline_size_; ++index) {
        if (inline_frames_[index] == token)
          return true;
      }
      return std::find(overflow_.begin(), overflow_.end(), token) != overflow_.end();
    }
    void push_back(std::uint64_t token) {
      if (inline_size_ < kInlineFrames) {
        inline_frames_[inline_size_++] = token;
        return;
      }
      overflow_.push_back(token);
    }
    void pop_back() noexcept {
      if (!overflow_.empty()) {
        overflow_.pop_back();
        return;
      }
      --inline_size_;
    }

  private:
    std::array<std::uint64_t, kInlineFrames> inline_frames_{};
    std::size_t inline_size_ = 0;
    std::vector<std::uint64_t> overflow_;
  };

  struct FrameDefer final {
    std::uint64_t token = 0;
    abi::Closure closure;
  };

  struct ActivePanic final {
    abi::EmptyInterface payload;
    bool recovered = false;
    std::uint64_t recovery_owner = 0;
  };

  std::vector<abi::Closure> defers;
  // Frame tokens and defers are separate LIFO streams. Shallow call stacks
  // stay inside the ExecutionContext and recursive/deep stacks spill to the
  // overflow vector; deferred closures pay metadata only when registered.
  LanguageFrameStack language_frames;
  std::vector<FrameDefer> frame_defers;
  std::vector<ActivePanic> panics;
  std::uint64_t pending_recovery_owner = 0;
  std::uint64_t active_invocation_token = 0;
  std::uint64_t next_invocation_token = 1;
  std::uint64_t next_language_frame_token = 1;
  std::atomic<bool> activation_claimed{false};
};

namespace {

struct CurrentExecution final {
  ExecutionContext *active = nullptr;
  std::uint64_t goroutine_id = 0;
  Runtime *bootstrap_runtime = nullptr;
  std::unique_ptr<ExecutionContext> bootstrap;
};

thread_local CurrentExecution current_execution;

abi::EmptyInterface normalizedPanicPayload(abi::EmptyInterface payload) noexcept {
  if (payload.type != nullptr)
    return payload;
  static const std::uint8_t sentinel = 1;
  static const abi::TypeDescriptor panic_nil_type = [] {
    abi::TypeDescriptor type;
    type.kind = abi::TypeKind::Struct;
    type.alignment = 1;
    type.flags = abi::TypeComparable | abi::TypeRegularMemory | abi::TypeNamed;
    type.size = 1;
    type.type_hash = 0x6c696f6e706e696cULL;
    type.name = "PanicNilError";
    type.package_path = "runtime";
    return type;
  }();
  return abi::EmptyInterface{&panic_nil_type,
                             const_cast<std::uint8_t *>(&sentinel)};
}

} // namespace

ExecutionContext::ExecutionContext(Runtime &owner, std::unique_ptr<Impl> impl) noexcept
    : owner_(&owner), impl_(std::move(impl)) {}
ExecutionContext::~ExecutionContext() = default;

std::unique_ptr<ExecutionContext> Runtime::makeExecutionContext() {
  return std::unique_ptr<ExecutionContext>(
      new ExecutionContext(*this, std::make_unique<ExecutionContext::Impl>()));
}

abi::Status Runtime::currentExecutionContext(ExecutionContext *&context,
                                             std::uint64_t &goroutine_id) noexcept {
  context = nullptr;
  goroutine_id = 0;
  if (current_execution.active != nullptr) {
    if (current_execution.active->owner_ != this)
      return abi::Status::InvalidArgument;
    context = current_execution.active;
    goroutine_id = current_execution.goroutine_id;
    return abi::Status::Ok;
  }
  if (current_execution.bootstrap != nullptr) {
    if (current_execution.bootstrap_runtime != this)
      return abi::Status::InvalidArgument;
  } else {
    try {
      current_execution.bootstrap = makeExecutionContext();
      current_execution.bootstrap_runtime = this;
    } catch (const std::bad_alloc &) {
      return abi::Status::AllocationFailure;
    }
  }
  context = current_execution.bootstrap.get();
  return context == nullptr ? abi::Status::AllocationFailure : abi::Status::Ok;
}

abi::Status Runtime::activateExecutionContext(ExecutionContext &context,
                                              std::uint64_t goroutine_id) noexcept {
  if (context.owner_ != this || context.impl_ == nullptr || goroutine_id == 0 ||
      current_execution.active != nullptr)
    return abi::Status::InvalidArgument;
  bool expected = false;
  if (!context.impl_->activation_claimed.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel, std::memory_order_acquire))
    return abi::Status::InvalidArgument;
  current_execution.active = &context;
  current_execution.goroutine_id = goroutine_id;
  return abi::Status::Ok;
}

abi::Status Runtime::deactivateExecutionContext(ExecutionContext &context,
                                                std::uint64_t goroutine_id) noexcept {
  if (context.owner_ != this || context.impl_ == nullptr || goroutine_id == 0 ||
      current_execution.active != &context || current_execution.goroutine_id != goroutine_id)
    return abi::Status::InvalidArgument;
  current_execution.active = nullptr;
  current_execution.goroutine_id = 0;
  context.impl_->activation_claimed.store(false, std::memory_order_release);
  return abi::Status::Ok;
}

abi::Status Runtime::enterLanguageFrame(ExecutionContext &context,
                                        std::uint64_t &token) noexcept {
  token = 0;
  if (context.owner_ != this || context.impl_ == nullptr)
    return abi::Status::InvalidArgument;
  std::uint64_t candidate = context.impl_->next_language_frame_token++;
  if (candidate == 0)
    candidate = context.impl_->next_language_frame_token++;
  if (candidate == 0)
    return abi::Status::Overflow;
  try {
    context.impl_->language_frames.push_back(candidate);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  token = candidate;
  return abi::Status::Ok;
}

abi::Status Runtime::leaveLanguageFrame(ExecutionContext &context,
                                        std::uint64_t token) noexcept {
  if (context.owner_ != this || context.impl_ == nullptr || token == 0 ||
      context.impl_->language_frames.empty() ||
      context.impl_->language_frames.back() != token ||
      (!context.impl_->frame_defers.empty() &&
       context.impl_->frame_defers.back().token == token))
    return abi::Status::InvalidArgument;
  if (context.impl_->pending_recovery_owner == token)
    context.impl_->pending_recovery_owner = 0;
  context.impl_->language_frames.pop_back();
  return abi::Status::Ok;
}

abi::Status Runtime::registerFrameDefer(ExecutionContext &context,
                                        std::uint64_t token,
                                        abi::Closure closure) noexcept {
  if (context.owner_ != this || context.impl_ == nullptr || closure.code == nullptr ||
      token == 0 || context.impl_->language_frames.empty() ||
      context.impl_->language_frames.back() != token)
    return abi::Status::InvalidArgument;
  try {
    context.impl_->frame_defers.push_back(ExecutionContext::Impl::FrameDefer{token, closure});
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::runFrameDefers(ExecutionContext &context,
                                    std::uint64_t token) noexcept {
  if (context.owner_ != this || context.impl_ == nullptr || token == 0 ||
      context.impl_->language_frames.empty() ||
      context.impl_->language_frames.back() != token)
    return abi::Status::InvalidArgument;
  while (!context.impl_->frame_defers.empty() &&
         context.impl_->frame_defers.back().token == token) {
    const abi::Closure closure = context.impl_->frame_defers.back().closure;
    context.impl_->frame_defers.pop_back();
    const abi::Status status = invokeDeferred(context, token, closure);
    if (status != abi::Status::Ok && status != abi::Status::Recovered)
      return status;
    if (context.impl_->language_frames.empty() ||
        context.impl_->language_frames.back() != token)
      return abi::Status::InvalidArgument;
    if (context.impl_->pending_recovery_owner != 0)
      break;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::beginFramePanic(ExecutionContext &context,
                                     std::uint64_t token,
                                     abi::EmptyInterface payload,
                                     std::uint64_t &recovery_owner) noexcept {
  recovery_owner = 0;
  if (context.owner_ != this || context.impl_ == nullptr || token == 0 ||
      context.impl_->language_frames.empty() ||
      context.impl_->language_frames.back() != token ||
      context.impl_->pending_recovery_owner != 0)
    return abi::Status::InvalidArgument;
  try {
    context.impl_->panics.push_back(
        ExecutionContext::Impl::ActivePanic{normalizedPanicPayload(payload), false, 0});
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }

  const std::size_t panic_index = context.impl_->panics.size() - 1U;
  abi::Status deferred_failure = abi::Status::Ok;
  std::size_t frame_index = context.impl_->language_frames.size();
  while (frame_index != 0 && context.impl_->pending_recovery_owner == 0) {
    --frame_index;
    const std::uint64_t owner_token = context.impl_->language_frames[frame_index];
    while (!context.impl_->frame_defers.empty() &&
           context.impl_->frame_defers.back().token == owner_token) {
      const abi::Closure closure = context.impl_->frame_defers.back().closure;
      context.impl_->frame_defers.pop_back();
      const std::size_t frame_count = context.impl_->language_frames.size();
      const abi::Status status = invokeDeferred(context, owner_token, closure);
      if (status != abi::Status::Ok && status != abi::Status::Recovered &&
          deferred_failure == abi::Status::Ok)
        deferred_failure = status;
      if (context.impl_->language_frames.size() != frame_count ||
          context.impl_->language_frames[frame_index] != owner_token) {
        deferred_failure = abi::Status::InvalidArgument;
        break;
      }
      if (context.impl_->pending_recovery_owner != 0)
        break;
    }
    if (deferred_failure != abi::Status::Ok ||
        context.impl_->panics[panic_index].recovered)
      break;
  }

  const ExecutionContext::Impl::ActivePanic active = context.impl_->panics[panic_index];
  context.impl_->panics.pop_back();
  if (deferred_failure != abi::Status::Ok)
    return deferred_failure;
  if (context.impl_->pending_recovery_owner != 0) {
    recovery_owner = context.impl_->pending_recovery_owner;
    return abi::Status::Ok;
  }
  if (!active.recovered)
    return abi::Status::Panic;
  recovery_owner = active.recovery_owner;
  context.impl_->pending_recovery_owner = recovery_owner;
  return abi::Status::Ok;
}

abi::Status Runtime::languageFrameCheckpoint(
    ExecutionContext &context, std::uint64_t token,
    LanguageFrameDisposition &disposition) noexcept {
  disposition = LanguageFrameDisposition::Continue;
  if (context.owner_ != this || context.impl_ == nullptr || token == 0 ||
      context.impl_->language_frames.empty() ||
      context.impl_->language_frames.back() != token)
    return abi::Status::InvalidArgument;
  const std::uint64_t owner = context.impl_->pending_recovery_owner;
  if (owner == 0)
    return abi::Status::Ok;
  if (owner == token) {
    disposition = LanguageFrameDisposition::RecoveryOwner;
    return abi::Status::Ok;
  }
  if (!context.impl_->language_frames.contains(owner))
    return abi::Status::InvalidArgument;
  disposition = LanguageFrameDisposition::Unwind;
  return abi::Status::Ok;
}

abi::Status Runtime::registerDefer(ExecutionContext &context, abi::Closure closure) noexcept {
  if (context.owner_ != this || closure.code == nullptr) {
    return abi::Status::InvalidArgument;
  }
  try {
    context.impl_->defers.push_back(closure);
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }
  return abi::Status::Ok;
}

abi::Status Runtime::invokeDeferred(ExecutionContext &context, std::uint64_t owner_token,
                                    abi::Closure closure) noexcept {
  std::uint64_t token = context.impl_->next_invocation_token++;
  if (token == 0) {
    token = context.impl_->next_invocation_token++;
  }
  const std::uint64_t previous_token = context.impl_->active_invocation_token;
  context.impl_->active_invocation_token = token;
  const DeferInvocation invocation(context, token, owner_token);
  const abi::Status status = invokeClosure(closure, &invocation, nullptr);
  context.impl_->active_invocation_token = previous_token;
  return status;
}

abi::Status Runtime::runDefers(ExecutionContext &context) noexcept {
  if (context.owner_ != this)
    return abi::Status::InvalidArgument;
  while (!context.impl_->defers.empty()) {
    const abi::Closure closure = context.impl_->defers.back();
    context.impl_->defers.pop_back();
    const abi::Status status = invokeDeferred(context, 0, closure);
    if (status != abi::Status::Ok && status != abi::Status::Recovered) {
      return status;
    }
  }
  return abi::Status::Ok;
}

abi::Status Runtime::beginPanic(ExecutionContext &context, abi::EmptyInterface payload) noexcept {
  if (context.owner_ != this)
    return abi::Status::InvalidArgument;
  try {
    context.impl_->panics.push_back(
        ExecutionContext::Impl::ActivePanic{normalizedPanicPayload(payload), false});
  } catch (const std::bad_alloc &) {
    return abi::Status::AllocationFailure;
  }

  const std::size_t panic_index = context.impl_->panics.size() - 1U;
  abi::Status deferred_failure = abi::Status::Ok;
  while (!context.impl_->defers.empty()) {
    const abi::Closure closure = context.impl_->defers.back();
    context.impl_->defers.pop_back();
    const abi::Status status = invokeDeferred(context, 0, closure);
    if (status != abi::Status::Ok && status != abi::Status::Recovered &&
        deferred_failure == abi::Status::Ok) {
      deferred_failure = status;
    }
  }

  const bool recovered = context.impl_->panics[panic_index].recovered;
  context.impl_->panics.pop_back();
  if (deferred_failure != abi::Status::Ok) {
    return deferred_failure;
  }
  return recovered ? abi::Status::Ok : abi::Status::Panic;
}

abi::Status Runtime::recover(const DeferInvocation &invocation,
                             abi::EmptyInterface &payload) noexcept {
  payload = {};
  if (invocation.context_ == nullptr) {
    return abi::Status::InvalidArgument;
  }
  ExecutionContext &context = *invocation.context_;
  if (context.owner_ != this)
    return abi::Status::InvalidArgument;
  if (invocation.token_ == 0 || invocation.token_ != context.impl_->active_invocation_token ||
      context.impl_->panics.empty()) {
    return abi::Status::Ok;
  }
  ExecutionContext::Impl::ActivePanic &active = context.impl_->panics.back();
  if (active.recovered) {
    return abi::Status::Ok;
  }
  active.recovered = true;
  active.recovery_owner = invocation.owner_token_;
  payload = active.payload;
  return abi::Status::Recovered;
}

abi::Status Runtime::runOpenDefers(ExecutionContext &context, std::uint64_t &bits,
                                   const abi::Closure *slots, std::uint32_t slot_count) noexcept {
  if (context.owner_ != this || slot_count > 64 || (slot_count != 0 && slots == nullptr) ||
      (slot_count < 64 && (bits >> slot_count) != 0)) {
    return abi::Status::InvalidArgument;
  }
  while (bits != 0) {
    std::uint32_t index = 63;
    while ((bits & (std::uint64_t{1} << index)) == 0) {
      --index;
    }
    bits &= ~(std::uint64_t{1} << index);
    const abi::Status status = invokeDeferred(context, 0, slots[index]);
    if (status != abi::Status::Ok && status != abi::Status::Recovered) {
      return status;
    }
  }
  return abi::Status::Ok;
}

} // namespace lions::runtime
