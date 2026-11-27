// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#ifndef LIONS_CODEGEN_RUNTIME_ABI_CONSTANTS_H
#define LIONS_CODEGEN_RUNTIME_ABI_CONSTANTS_H

// Compiler-side declarations of the frozen runtime wire contract.  CodeGen
// deliberately owns these independently: the bilateral ABI tests compare its
// emitted bytes/symbols with Runtime, while the compiler component never
// includes or links the Runtime implementation component.

#include <cstddef>
#include <cstdint>

namespace lions::runtime::abi {

inline constexpr std::uint32_t object_abi_version = 0;
inline constexpr std::uint32_t helper_abi_version = 0;
inline constexpr std::uint64_t module_magic = UINT64_C(0x4c494f4e534d3036);

enum class Status : std::int32_t { InvalidOperationFrame = 14 };
enum TypeFlag : std::uint32_t {
  TypeComparable = 1U << 0U,
  TypeDirectInterface = 1U << 1U,
  TypeRegularMemory = 1U << 2U,
};
enum class RuntimeOperation : std::uint32_t {
  Allocate = 0,
  TypedCopy = 1,
  MapLookup = 2,
  MapInsert = 3,
  MapIter = 4,
  InterfaceBox = 5,
  InterfaceAssert = 6,
  MakeClosure = 7,
  IndirectCall = 8,
  RegisterDefer = 9,
  RunDefers = 10,
  BeginPanic = 11,
  Recover = 12,
  Spawn = 13,
  ChannelSend = 14,
  ChannelReceive = 15,
  ChannelClose = 16,
  Select = 17,
  SafepointPoll = 18,
  ForeignCall = 19,
  RangeNext = 20,
};

struct ModuleDescriptor final {
  std::byte wire[88];
};
static_assert(sizeof(ModuleDescriptor) == 88);

} // namespace lions::runtime::abi

namespace lions::runtime::channelabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr std::uint32_t abiVersionV2 = 2;
inline constexpr const char *makeProviderSymbolV1 = "lions.rt.v1.channel_make";
inline constexpr const char *makeProviderSymbolV2 = "lions.rt.v2.channel_make";
inline constexpr const char *makeProviderSymbolV3 = "lions.rt.v3.channel_make";
inline constexpr const char *lengthProviderSymbolV1 = "lions.rt.v1.channel_length";
inline constexpr const char *capacityProviderSymbolV1 = "lions.rt.v1.channel_capacity";
inline constexpr const char *sendProviderSymbolV1 = "lions.rt.v1.channel_send";
inline constexpr const char *sendProviderSymbolV2 = "lions.rt.v2.channel_send";
inline constexpr const char *trySendProviderSymbolV3 = "lions.rt.v3.channel_try_send";
inline constexpr const char *receiveProviderSymbolV1 = "lions.rt.v1.channel_receive";
inline constexpr const char *closeProviderSymbolV1 = "lions.rt.v1.channel_close";
inline constexpr const char *selectProviderSymbolV1 = "lions.rt.v1.channel_select";
inline constexpr const char *selectProviderSymbolV2 = "lions.rt.v2.channel_select";
inline constexpr const char *trySelectProviderSymbolV3 = "lions.rt.v3.channel_try_select";
enum class StatusV1 : std::int32_t { WouldBlock = 1 };
enum class SelectOperationV1 : std::uint8_t { Send = 0, Receive = 1 };
struct SelectCaseV1 final {
  std::byte wire[40];
};
struct SelectFrameV1 final {
  std::byte wire[48];
};

} // namespace lions::runtime::channelabi

namespace lions::runtime::contextabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *currentProviderSymbolV1 = "lions.rt.v1.current_execution_context";
struct CurrentFrameV1 final {
  std::byte wire[40];
};

} // namespace lions::runtime::contextabi

namespace lions::runtime::frameabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *enterProviderSymbolV1 = "lions.rt.v1.enter_language_frame";
inline constexpr const char *leaveProviderSymbolV1 = "lions.rt.v1.leave_language_frame";
inline constexpr const char *enterProviderSymbolV2 = "lions.rt.v2.enter_language_frame";
inline constexpr const char *leaveProviderSymbolV2 = "lions.rt.v2.leave_language_frame";
inline constexpr const char *registerDeferProviderSymbolV1 = "lions.rt.v1.register_frame_defer";
inline constexpr const char *runDefersProviderSymbolV1 = "lions.rt.v1.run_frame_defers";
inline constexpr const char *beginPanicProviderSymbolV1 = "lions.rt.v1.begin_frame_panic";
inline constexpr const char *checkpointProviderSymbolV1 = "lions.rt.v1.language_frame_checkpoint";
inline constexpr const char *checkpointProviderSymbolV2 = "lions.rt.v2.language_frame_checkpoint";

} // namespace lions::runtime::frameabi

namespace lions::runtime::mapabi {

inline constexpr std::uint32_t abiVersionV2 = 2;
inline constexpr const char *makeProviderSymbolV1 = "lions.rt.v1.map_make";
inline constexpr const char *makeProviderSymbolV2 = "lions.rt.v2.map_make";
inline constexpr const char *makeProviderSymbolV3 = "lions.rt.v3.map_make";
inline constexpr const char *makeStackProviderSymbolV1 = "lions.rt.v1.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV2 = "lions.rt.v2.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV3 = "lions.rt.v3.map_make_stack";
inline constexpr const char *makeStackProviderSymbolV4 = "lions.rt.v4.map_make_stack";
inline constexpr const char *destroyStackProviderSymbolV1 = "lions.rt.v1.map_destroy_stack";
inline constexpr std::size_t stackStorageBytesV1 = 1024U;
inline constexpr std::size_t hintedStackStorageBytesV2 = 8192U;
inline constexpr std::size_t stackStorageAlignmentV1 = 16U;
inline constexpr const char *lengthProviderSymbolV2 = "lions.rt.v2.map_length";
inline constexpr const char *rangeNextProviderSymbolV2 = "lions.rt.v2.map_range_next";
inline constexpr const char *lookupProviderSymbolV3 = "lions.rt.v3.map_lookup";
inline constexpr const char *assignProviderSymbolV3 = "lions.rt.v3.map_assign";
inline constexpr const char *rangeNextProviderSymbolV3 = "lions.rt.v3.map_range_next";
inline constexpr const char *lookupRegularProviderSymbolV4 = "lions.rt.v4.map_lookup_regular";
inline constexpr const char *assignRegularProviderSymbolV4 = "lions.rt.v4.map_assign_regular";
inline constexpr const char *lookupInterfaceProviderSymbolV4 = "lions.rt.v4.map_lookup_interface";
inline constexpr const char *assignInterfaceProviderSymbolV4 = "lions.rt.v4.map_assign_interface";
inline constexpr const char *lookupFast64ProviderSymbolV5 = "lions.rt.v5.map_lookup_fast64";
inline constexpr const char *assignFast64ProviderSymbolV5 = "lions.rt.v5.map_assign_fast64";
inline constexpr const char *lookupFastStringProviderSymbolV5 = "lions.rt.v5.map_lookup_faststr";
inline constexpr const char *assignFastStringProviderSymbolV5 = "lions.rt.v5.map_assign_faststr";
inline constexpr const char *lookupFastStringTrustedProviderSymbolV6 =
    "lions.rt.v6.map_lookup_faststr_trusted";
inline constexpr const char *assignFastStringTrustedProviderSymbolV6 =
    "lions.rt.v6.map_assign_faststr_trusted";
inline constexpr const char *lookupFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_lookup_fast64_trusted";
inline constexpr const char *assignFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_assign_fast64_trusted";
inline constexpr const char *assignFast64TrustedNativePointerProviderSymbolV7 =
    "lions.rt.v7.map_assign_fast64_trusted_native_pointer_no_range";
inline constexpr const char *assignFast64TrustedPointerFreeProviderSymbolV7 =
    "lions.rt.v7.map_assign_fast64x64_trusted_pointer_free_no_range";
inline constexpr const char *lookupFast64WordProviderSymbolV7 =
    "lions.rt.v7.map_lookup_fast64x64";
inline constexpr const char *lookupFast64WordTrustedProviderSymbolV7 =
    "lions.rt.v7.map_lookup_fast64x64_trusted";
inline constexpr const char *deleteFast64TrustedProviderSymbolV6 =
    "lions.rt.v6.map_delete_fast64_trusted";

} // namespace lions::runtime::mapabi

namespace lions::runtime::sliceabi {

inline constexpr std::uint32_t abiVersionV1 = 1;
inline constexpr const char *copyProviderSymbolV1 = "lions.rt.v1.slice_copy";
inline constexpr const char *makePointerFreeProviderSymbolV2 =
    "lions.rt.v2.slice_make_pointer_free";

} // namespace lions::runtime::sliceabi

#endif
