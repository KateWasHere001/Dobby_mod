
#include "dobby/dobby_internal.h"
#include "core/arch/Cpu.h"

#include <unistd.h>
#include <sys/mman.h>
#include <string.h>

#if !defined(__APPLE__)

// Code arenas can come from the host's executable memfd pool, which is mapped read/execute:
// making that mapping writable would briefly remove PROT_EXEC from pages that other threads may
// be executing. The host exposes a writable alias of the same pages instead; when the address
// belongs to the pool, write through the alias and leave the executable view untouched. Weak so
// Dobby still builds and runs standalone.
extern "C" void *vector_exec_pool_write_addr(void *addr) __attribute__((weak));

PUBLIC int DobbyCodePatch(void *address, uint8_t *buffer, uint32_t buffer_size) {
#if defined(__ANDROID__) || defined(__linux__)
  if (vector_exec_pool_write_addr != nullptr) {
    void *write_addr = vector_exec_pool_write_addr(address);
    if (write_addr != address) {
      memcpy(write_addr, buffer, buffer_size);
      ClearCache(address, (void *)((addr_t)address + buffer_size));
      return 0;
    }
  }
  int page_size = (int)sysconf(_SC_PAGESIZE);
  uintptr_t patch_page = ALIGN_FLOOR(address, page_size);
  uintptr_t patch_end_page = ALIGN_FLOOR((uintptr_t)address + buffer_size, page_size);

  // change page permission as rwx
  mprotect((void *)patch_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
  if (patch_page != patch_end_page) {
    mprotect((void *)patch_end_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
  }

  // patch buffer
  memcpy(address, buffer, buffer_size);

  // restore page permission
  mprotect((void *)patch_page, page_size, PROT_READ | PROT_EXEC);
  if (patch_page != patch_end_page) {
    mprotect((void *)patch_end_page, page_size, PROT_READ | PROT_EXEC);
  }

  addr_t clear_start_ = (addr_t)address;
  ClearCache((void *)clear_start_, (void *)(clear_start_ + buffer_size));
#endif
  return 0;
}

#endif