#include "com_github_unidbg_arm_backend_unicorn_Unicorn.h"
#include "khash.h"
#include <unicorn/unicorn.h>

#define SEARCH_BPS_COUNT 8

KHASH_MAP_INIT_INT64(64, char)

struct new_hook;

typedef struct unicorn {
  khash_t(64) *bps_map;
  uint64_t bps[SEARCH_BPS_COUNT];
  uc_engine *uc;
  jint singleStep;
  jboolean fastDebug;
  uc_hook count_hook;
  uint64_t emu_count;
  uint64_t emu_counter;
  struct new_hook *hook_list;
  int running; // emu_start calls in progress, nested ones included
  struct new_hook *deleted_hooks; // Hooks deleted while running, freed when the outermost emu_start returns
} *t_unicorn;

struct new_hook {
    uc_hook hh;
    jobject hook;
    t_unicorn unicorn;
    struct new_hook *next;
    // Deleted while running: unicorn still calls the callback in the rest of the translated block running, which
    // inlines the call when the hook is the only one of its type, so the callbacks return at once
    int deleted;
};
