// SPDX-FileCopyrightText: 2026 Lions contributors
// SPDX-License-Identifier: LicenseRef-Lions-Project

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string_view>

struct List;

struct GoInterface final {
  const void *type;
  void *data;
};

struct Element final {
  Element *next;
  Element *prev;
  List *list;
  GoInterface value;
};

struct List final {
  Element root;
  std::int64_t length;
};

static_assert(sizeof(GoInterface) == 16 && sizeof(Element) == 40 && sizeof(List) == 48);
static_assert(offsetof(Element, value) == 24 && offsetof(List, length) == 40);

#define LIST_SYMBOL(name) "lions$container$2Flist$2E$28$2AList$29$2E" name
#define ELEMENT_SYMBOL(name) "lions$container$2Flist$2E$28$2AElement$29$2E" name

extern "C" Element *ElementNext(Element *) asm(ELEMENT_SYMBOL("Next"));
extern "C" Element *ElementPrev(Element *) asm(ELEMENT_SYMBOL("Prev"));
extern "C" List *ListInit(List *) asm(LIST_SYMBOL("Init"));
extern "C" std::int64_t ListLen(List *) asm(LIST_SYMBOL("Len"));
extern "C" Element *ListFront(List *) asm(LIST_SYMBOL("Front"));
extern "C" Element *ListBack(List *) asm(LIST_SYMBOL("Back"));
extern "C" GoInterface ListRemove(List *, Element *) asm(LIST_SYMBOL("Remove"));
extern "C" Element *ListPushFront(List *, GoInterface) asm(LIST_SYMBOL("PushFront"));
extern "C" Element *ListPushBack(List *, GoInterface) asm(LIST_SYMBOL("PushBack"));
extern "C" Element *ListInsertBefore(List *, GoInterface,
                                     Element *) asm(LIST_SYMBOL("InsertBefore"));
extern "C" Element *ListInsertAfter(List *, GoInterface, Element *) asm(LIST_SYMBOL("InsertAfter"));
extern "C" void ListMoveToFront(List *, Element *) asm(LIST_SYMBOL("MoveToFront"));
extern "C" void ListMoveToBack(List *, Element *) asm(LIST_SYMBOL("MoveToBack"));
extern "C" void ListMoveBefore(List *, Element *, Element *) asm(LIST_SYMBOL("MoveBefore"));
extern "C" void ListMoveAfter(List *, Element *, Element *) asm(LIST_SYMBOL("MoveAfter"));
extern "C" void ListPushBackList(List *, List *) asm(LIST_SYMBOL("PushBackList"));
extern "C" void ListPushFrontList(List *, List *) asm(LIST_SYMBOL("PushFrontList"));
extern "C" List *ListNew() asm("lions$container$2Flist$2ENew");

struct OperationHeader final {
  std::uint32_t version;
  std::uint32_t frame_size;
  std::uint32_t operation;
  std::uint32_t reserved;
  void *runtime;
};

struct TypePrefix final {
  std::uint32_t version;
  std::uint8_t kind;
  std::uint8_t alignment;
  std::uint16_t reserved;
  std::uint32_t flags;
  std::uint32_t padding;
  std::uint64_t size;
  std::uint64_t pointer_bytes;
};

struct AllocateFrame final {
  OperationHeader header;
  const TypePrefix *type;
  std::uintptr_t count;
  void **result;
};

struct TypedCopyFrame final {
  OperationHeader header;
  const TypePrefix *type;
  void *destination;
  const void *source;
};

struct GoPanicFrame final {
  std::uint32_t version;
  std::uint32_t size;
  std::uint32_t reason;
  std::uint32_t flags;
  std::int64_t value;
  std::int64_t bound;
  std::int32_t status;
  std::uint32_t reserved;
};

static_assert(sizeof(OperationHeader) == 24 && sizeof(TypePrefix) == 32 &&
              sizeof(AllocateFrame) == 48 && sizeof(TypedCopyFrame) == 48 &&
              sizeof(GoPanicFrame) == 40);

extern "C" std::int32_t Allocate(void *) asm("lions.rt.v0.allocate");
extern "C" void TypedCopy(void *) asm("lions.rt.v0.typed_copy");
extern "C" [[noreturn]] void GoPanic(const void *) asm("lions.rt.v1.go_panic");

static int allocation_calls = 0;
static int typed_copy_calls = 0;
static int allocation_status = 0;
static std::uint32_t allocation_sizes = 0;
static std::uint32_t typed_copy_sizes = 0;

static std::uint32_t sizeBit(std::uint64_t size) {
  if (size == sizeof(void *))
    return 1U;
  if (size == sizeof(GoInterface))
    return 2U;
  if (size == sizeof(Element))
    return 4U;
  if (size == sizeof(List))
    return 8U;
  return 0U;
}

extern "C" std::int32_t Allocate(void *raw) {
  auto *frame = static_cast<AllocateFrame *>(raw);
  if (frame == nullptr || frame->header.version != 0 ||
      frame->header.frame_size != sizeof(AllocateFrame) || frame->header.operation != 0 ||
      frame->header.reserved != 0 || frame->header.runtime != nullptr || frame->type == nullptr ||
      frame->type->version != 0 || frame->type->size == 0 || frame->count != 1 ||
      frame->result == nullptr || sizeBit(frame->type->size) == 0)
    return 14;
  if (allocation_status != 0)
    return allocation_status;
  *frame->result = std::calloc(frame->count, frame->type->size);
  if (*frame->result == nullptr)
    return 4;
  allocation_sizes |= sizeBit(frame->type->size);
  ++allocation_calls;
  return 0;
}

extern "C" void TypedCopy(void *raw) {
  auto *frame = static_cast<TypedCopyFrame *>(raw);
  if (frame == nullptr || frame->header.version != 0 ||
      frame->header.frame_size != sizeof(TypedCopyFrame) || frame->header.operation != 1 ||
      frame->header.reserved != 0 || frame->header.runtime != nullptr || frame->type == nullptr ||
      frame->type->version != 0 || frame->type->size == 0 || frame->type->pointer_bytes == 0 ||
      frame->destination == nullptr || frame->source == nullptr ||
      (sizeBit(frame->type->size) & 7U) == 0)
    std::_Exit(91);
  std::memcpy(frame->destination, frame->source, frame->type->size);
  typed_copy_sizes |= sizeBit(frame->type->size);
  ++typed_copy_calls;
}

extern "C" [[noreturn]] void GoPanic(const void *raw) {
  auto *frame = static_cast<const GoPanicFrame *>(raw);
  if (frame == nullptr || frame->version != 1 || frame->size != sizeof(GoPanicFrame) ||
      frame->reason != 4 || frame->flags != 1 || frame->value != 1 || frame->bound != 0 ||
      frame->status != 4 || frame->reserved != 0)
    std::_Exit(92);
  std::_Exit(63);
}

static const int type_anchor = 0;

GoInterface value(void *data) { return {&type_anchor, data}; }

bool sameValue(const GoInterface &actual, const void *expected) {
  return actual.type == &type_anchor && actual.data == expected;
}

bool checkList(List *list, std::initializer_list<const void *> expected) {
  if (list == nullptr || ListLen(list) != static_cast<std::int64_t>(expected.size()) ||
      list->length != static_cast<std::int64_t>(expected.size()))
    return false;
  if (expected.size() == 0U) {
    return ListFront(list) == nullptr && ListBack(list) == nullptr &&
           ((list->root.next == nullptr && list->root.prev == nullptr) ||
            (list->root.next == &list->root && list->root.prev == &list->root));
  }
  Element *current = ListFront(list);
  Element *previous = nullptr;
  auto wanted = expected.begin();
  for (std::size_t index = 0; index < expected.size(); ++index, ++wanted) {
    if (current == nullptr || current->list != list ||
        current->prev != (previous == nullptr ? &list->root : previous) ||
        ElementPrev(current) != previous || !sameValue(current->value, *wanted))
      return false;
    Element *next = index + 1U == expected.size() ? nullptr : current->next;
    if (current->next != (next == nullptr ? &list->root : next) || ElementNext(current) != next)
      return false;
    previous = current;
    current = next;
  }
  return current == nullptr && previous == ListBack(list) && list->root.next == ListFront(list) &&
         list->root.prev == ListBack(list);
}

int behavior() {
  int v1 = 1, v2 = 2, v3 = 3, v4 = 4, v5 = 5, v8 = 8;
  int banana = 9, letter = 10;

  List zero{};
  if (!checkList(&zero, {}) || ListInit(&zero) != &zero || !checkList(&zero, {}))
    return 1;

  List *list = ListNew();
  if (!checkList(list, {}))
    return 2;
  Element *single = ListPushFront(list, value(&letter));
  if (!checkList(list, {&letter}))
    return 3;
  ListMoveToFront(list, single);
  ListMoveToBack(list, single);
  if (!checkList(list, {&letter}))
    return 4;
  GoInterface removed = ListRemove(list, single);
  if (!sameValue(removed, &letter) || single->next != nullptr || single->prev != nullptr ||
      single->list != nullptr || !sameValue(single->value, &letter) || !checkList(list, {}))
    return 5;

  Element *e2 = ListPushFront(list, value(&v2));
  Element *e1 = ListPushFront(list, value(&v1));
  Element *e3 = ListPushBack(list, value(&v3));
  Element *e4 = ListPushBack(list, value(&banana));
  if (!checkList(list, {&v1, &v2, &v3, &banana}))
    return 6;
  ListRemove(list, e2);
  ListMoveToFront(list, e3);
  if (!checkList(list, {&v3, &v1, &banana}))
    return 7;
  ListMoveToFront(list, e1);
  ListMoveToBack(list, e3);
  if (!checkList(list, {&v1, &banana, &v3}))
    return 8;
  ListMoveToFront(list, e3);
  ListMoveToFront(list, e3);
  ListMoveToBack(list, e3);
  ListMoveToBack(list, e3);
  if (!checkList(list, {&v1, &banana, &v3}))
    return 9;

  e2 = ListInsertBefore(list, value(&v2), e1);
  if (!checkList(list, {&v2, &v1, &banana, &v3}))
    return 10;
  ListRemove(list, e2);
  e2 = ListInsertBefore(list, value(&v2), e4);
  if (!checkList(list, {&v1, &v2, &banana, &v3}))
    return 11;
  ListRemove(list, e2);
  e2 = ListInsertBefore(list, value(&v2), e3);
  if (!checkList(list, {&v1, &banana, &v2, &v3}))
    return 12;
  ListRemove(list, e2);
  e2 = ListInsertAfter(list, value(&v2), e1);
  if (!checkList(list, {&v1, &v2, &banana, &v3}))
    return 13;
  ListRemove(list, e2);
  e2 = ListInsertAfter(list, value(&v2), e4);
  if (!checkList(list, {&v1, &banana, &v2, &v3}))
    return 14;
  ListRemove(list, e2);
  e2 = ListInsertAfter(list, value(&v2), e3);
  if (!checkList(list, {&v1, &banana, &v3, &v2}))
    return 15;
  ListRemove(list, e2);

  List *l1 = ListNew();
  List *l2 = ListNew();
  ListPushBack(l1, value(&v1));
  ListPushBack(l1, value(&v2));
  ListPushBack(l1, value(&v3));
  ListPushBack(l2, value(&v4));
  ListPushBack(l2, value(&v5));
  List *l3 = ListNew();
  ListPushBackList(l3, l1);
  ListPushBackList(l3, l2);
  if (!checkList(l3, {&v1, &v2, &v3, &v4, &v5}) || !checkList(l1, {&v1, &v2, &v3}) ||
      !checkList(l2, {&v4, &v5}))
    return 16;
  l3 = ListNew();
  ListPushFrontList(l3, l2);
  ListPushFrontList(l3, l1);
  if (!checkList(l3, {&v1, &v2, &v3, &v4, &v5}))
    return 17;
  l3 = ListNew();
  ListPushBackList(l3, l1);
  ListPushBackList(l3, l3);
  if (!checkList(l3, {&v1, &v2, &v3, &v1, &v2, &v3}))
    return 18;
  l3 = ListNew();
  ListPushFrontList(l3, l1);
  ListPushFrontList(l3, l3);
  if (!checkList(l3, {&v1, &v2, &v3, &v1, &v2, &v3}))
    return 19;

  List zero_front{}, zero_back{}, zero_front_list{}, zero_back_list{};
  ListPushFront(&zero_front, value(&v1));
  ListPushBack(&zero_back, value(&v1));
  ListPushFrontList(&zero_front_list, &zero_front);
  ListPushBackList(&zero_back_list, &zero_back);
  if (!checkList(&zero_front, {&v1}) || !checkList(&zero_back, {&v1}) ||
      !checkList(&zero_front_list, {&v1}) || !checkList(&zero_back_list, {&v1}))
    return 20;

  Element foreign{};
  if (ListInsertBefore(list, value(&v8), &foreign) != nullptr ||
      ListInsertAfter(list, value(&v8), &foreign) != nullptr ||
      !checkList(list, {&v1, &banana, &v3}))
    return 21;
  Element *foreign_element = ListPushBack(l2, value(&v8));
  ListMoveBefore(list, e1, foreign_element);
  ListMoveAfter(list, e1, foreign_element);
  if (!checkList(list, {&v1, &banana, &v3}))
    return 22;

  List *moves = ListNew();
  Element *m1 = ListPushBack(moves, value(&v1));
  Element *m2 = ListPushBack(moves, value(&v2));
  Element *m3 = ListPushBack(moves, value(&v3));
  Element *m4 = ListPushBack(moves, value(&v4));
  ListMoveAfter(moves, m3, m3);
  ListMoveBefore(moves, m2, m2);
  ListMoveBefore(moves, m2, m4);
  if (!checkList(moves, {&v1, &v3, &v2, &v4}))
    return 23;
  ListMoveBefore(moves, m4, m1);
  if (!checkList(moves, {&v4, &v1, &v3, &v2}))
    return 24;
  ListMoveAfter(moves, m2, m1);
  if (!checkList(moves, {&v4, &v1, &v2, &v3}))
    return 25;
  ListMoveAfter(moves, m1, m2);
  if (!checkList(moves, {&v4, &v2, &v1, &v3}))
    return 26;

  Element *removed_element = ListFront(l1);
  GoInterface first_remove = ListRemove(l1, removed_element);
  GoInterface repeated_remove = ListRemove(l1, removed_element);
  Element *foreign_to_l2 = ListFront(l1);
  if (!sameValue(first_remove, &v1) || !sameValue(repeated_remove, &v1) ||
      !checkList(l1, {&v2, &v3}) || foreign_to_l2 == nullptr ||
      ElementNext(removed_element) != nullptr || ElementPrev(removed_element) != nullptr)
    return 27;
  ListRemove(l2, foreign_to_l2);
  if (!checkList(l2, {&v4, &v5, &v8}))
    return 28;

  if (allocation_calls != 55 || allocation_sizes != 12U || typed_copy_calls < 400 ||
      typed_copy_sizes != 5U) {
    std::fprintf(stderr,
                 "provider evidence mismatch: allocations=%d allocation-sizes=%u "
                 "typed-copies=%d typed-copy-sizes=%u\n",
                 allocation_calls, allocation_sizes, typed_copy_calls, typed_copy_sizes);
    return 29;
  }
  std::printf("container-list-ok allocations=%d typed-copies=%d\n", allocation_calls,
              typed_copy_calls);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--allocation-panic") {
    allocation_status = 4;
    static_cast<void>(ListNew());
    return 93;
  }
  return behavior();
}
