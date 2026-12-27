// SQLite with what the library of iOS has besides: functions for SQL that every connection knows, and those that iOS 7.1.2 exports for
// the frameworks of Apple.

#include "options.h"
#include "sqlite3.c"

#include "ext/misc/ieee754.c"
#include "ext/misc/uuid.c"
#include "src/test_intarray.c"

int unidbg_sqlite_extensions(sqlite3 *db) {
  int result = sqlite3_ieee_init(db, NULL, NULL);
  return result == SQLITE_OK ? sqlite3_uuid_init(db, NULL, NULL) : result;
}

typedef int (*BusyCallback)(void *, int);
SQLITE_API BusyCallback _sqlite3_system_busy_handler(void) {
  return sqliteDefaultBusyCallback;
}

/** It frees what the caches do not need, which nobody but the memory notices. */
SQLITE_API void _sqlite3_purgeEligiblePagerCacheMemory(void) {
  sqlite3_release_memory(INT_MAX);
}

SQLITE_API void _sqlite_auto_profile(void *info, const char *sql, sqlite3_uint64 nanoseconds) {
  fprintf(stderr, "Query: %s\n Execution Time: %llu ms\n", sql, nanoseconds / 1000000);
}
SQLITE_API void _sqlite_auto_trace(void *info, const char *sql) {
  fprintf(stderr, "TraceSQL(%p): %s\n", info, sql);
}
