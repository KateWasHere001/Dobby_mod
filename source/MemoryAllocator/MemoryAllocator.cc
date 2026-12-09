#include "dobby/dobby_internal.h"

#include "PlatformUnifiedInterface/MemoryAllocator.h"

namespace {

// Code arenas used to be anonymous mappings (PROT_NONE, then mprotect'd RX by
// allocateCodeMemoryArena), i.e. an "anonymous executable memory" region that injection
// detectors flag and that kernel-side path hiding (SUSFS sus_map) cannot cover. The host
// prepares a memfd pool while the process is still in the zygote SELinux domain (pages appear as
// `/memfd:jit-cache (deleted)`, like ART's JIT cache); take a page-aligned arena from it when
// available. The address returned here is the read/execute alias, and DobbyCodePatch() writes
// through the host's writable alias of the same pages. A memfd created here -- in the
// app/system_server domain -- is labelled <domain>_tmpfs and the kernel refuses PROT_EXEC on it
// (system_server crashes), so the fallback is the old anonymous allocation, never a locally
// created memfd.
extern "C" void *vector_exec_pool_alloc(size_t size) __attribute__((weak));

}  // namespace

static void *AllocateCodeArena(size_t size) {
  if (vector_exec_pool_alloc != nullptr) {
    if (void *arena = vector_exec_pool_alloc(size)) {
      return arena;
    }
  }
  return OSMemory::Allocate(size, kNoAccess);
}

MemBlock *MemoryArena::allocMemBlock(size_t size) {
  // insufficient memory
  if (this->end - this->cursor_addr < size) {
    return nullptr;
  }

  auto result = new MemBlock(cursor_addr, size);
  cursor_addr += size;
  return result;
}

MemoryAllocator *MemoryAllocator::shared_allocator = nullptr;
MemoryAllocator *MemoryAllocator::SharedAllocator() {
  if (MemoryAllocator::shared_allocator == nullptr) {
    MemoryAllocator::shared_allocator = new MemoryAllocator();
  }
  return MemoryAllocator::shared_allocator;
}

CodeMemoryArena *MemoryAllocator::allocateCodeMemoryArena(uint32_t size) {
  CHECK_EQ(size % OSMemory::PageSize(), 0);
  uint32_t arena_size = size;
  auto arena_addr = AllocateCodeArena(arena_size);
  OSMemory::SetPermission(arena_addr, arena_size, kReadExecute);

  auto result = new CodeMemoryArena((addr_t)arena_addr, (size_t)arena_size);
  code_arenas.push_back(result);
  return result;
}

CodeMemBlock *MemoryAllocator::allocateExecBlock(uint32_t size) {
  CodeMemBlock *block = nullptr;
  for (auto iter = code_arenas.begin(); iter != code_arenas.end(); iter++) {
    auto arena = static_cast<CodeMemoryArena *>(*iter);
    block = arena->allocMemBlock(size);
    if (block)
      break;
  }
  if (!block) {
    // allocate new arena
    auto arena_size = ALIGN_CEIL(size, OSMemory::PageSize());
    auto arena = allocateCodeMemoryArena(arena_size);
    block = arena->allocMemBlock(size);
    CHECK_NOT_NULL(block);
  }

  DEBUG_LOG("[memory allocator] allocate exec memory at: %p, size: %p", block->addr, block->size);
  return block;
}

uint8_t *MemoryAllocator::allocateExecMemory(uint32_t size) {
  auto block = allocateExecBlock(size);
  return (uint8_t *)block->addr;
}
uint8_t *MemoryAllocator::allocateExecMemory(uint8_t *buffer, uint32_t buffer_size) {
  auto mem = allocateExecMemory(buffer_size);
  auto ret = DobbyCodePatch(mem, buffer, buffer_size);
  CHECK_EQ(ret, 0);
  return mem;
}

DataMemoryArena *MemoryAllocator::allocateDataMemoryArena(uint32_t size) {
  DataMemoryArena *result = nullptr;

  uint32_t buffer_size = ALIGN_CEIL(size, OSMemory::PageSize());
  void *buffer = OSMemory::Allocate(buffer_size, kNoAccess);
  OSMemory::SetPermission(buffer, buffer_size, kReadWrite);

  result = new DataMemoryArena((addr_t)buffer, (size_t)buffer_size);
  data_arenas.push_back(result);
  return result;
}

DataMemBlock *MemoryAllocator::allocateDataBlock(uint32_t size) {
  CodeMemBlock *block = nullptr;
  for (auto iter = data_arenas.begin(); iter != data_arenas.end(); iter++) {
    auto arena = static_cast<DataMemoryArena *>(*iter);
    block = arena->allocMemBlock(size);
    if (block)
      break;
  }
  if (!block) {
    // allocate new arena
    auto arena = allocateCodeMemoryArena(size);
    block = arena->allocMemBlock(size);
    CHECK_NOT_NULL(block);
  }

  DEBUG_LOG("[memory allocator] allocate data memory at: %p, size: %p", block->addr, block->size);
  return block;
}

uint8_t *MemoryAllocator::allocateDataMemory(uint32_t size) {
  auto block = allocateDataBlock(size);
  return (uint8_t *)block->addr;
}

uint8_t *MemoryAllocator::allocateDataMemory(uint8_t *buffer, uint32_t buffer_size) {
  auto mem = allocateDataMemory(buffer_size);
  memcpy(mem, buffer, buffer_size);
  return mem;
}
