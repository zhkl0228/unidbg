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
  int code_callbacks; // code hook callbacks running, see cb_hookcode_new
  uint64_t code_callback_address; // the address of the innermost
} *t_unicorn;

struct new_hook {
    uc_hook hh;
    jobject hook;
    t_unicorn unicorn;
    struct new_hook *next;
    // Added by a code hook callback: the instruction it is for, which runs again from new code, is not for this hook
    int skip_armed;
    uint64_t skip_address;
};
