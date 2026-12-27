// SQLite with what the library of iOS has besides: functions for SQL that every connection knows, and those that iOS 7.1.2 exports for
// the frameworks of Apple.

#include "options.h"
#define sqlite3_file_control unidbg_sqlite_file_control
#include "sqlite3.c"
#undef sqlite3_file_control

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

// Of sqlite3_private.h of Apple: SQLITE_FCNTL_TRUNCATE_DATABASE and what the new database is to be, all of it optional.
#define TRUNCATE_DATABASE 101
#define TRUNCATE_WAL 1
#define TRUNCATE_AUTO_VACUUM(flags) (flags >> 2 & 3)
#define TRUNCATE_PAGE_SIZE(flags) (flags >> 4 & 7)
#define TRUNCATE_FORCE 0x80

static int execute(sqlite3 *db, const char *format, const char *name, int value) {
  char *sql = sqlite3_mprintf(format, name, value);
  int result = sql == NULL ? SQLITE_NOMEM : sqlite3_exec(db, sql, NULL, NULL, NULL);
  sqlite3_free(sql);
  return result;
}

/**
 * Empties a database, also a damaged one. Apple writes over the file, this is the way of SQLite for it. The file has a page then without
 * any flag, where that of Apple has nothing.
 */
static int truncateDatabase(sqlite3 *db, const char *name, int flags) {
  sqlite3_db_config(db, SQLITE_DBCONFIG_RESET_DATABASE, 1, NULL);
  int result = execute(db, "PRAGMA \"%w\".journal_mode=delete", name, 0);
  if (result != SQLITE_BUSY || flags & TRUNCATE_FORCE) { // if other connections read it, its log stays and with it the size of the pages
    if (TRUNCATE_PAGE_SIZE(flags)) {
      execute(db, "PRAGMA \"%w\".page_size=%d", name, 512 << TRUNCATE_PAGE_SIZE(flags));
    }
    if (TRUNCATE_AUTO_VACUUM(flags) || flags & TRUNCATE_WAL) {
      execute(db, "PRAGMA \"%w\".auto_vacuum=%d", name, TRUNCATE_AUTO_VACUUM(flags) ? TRUNCATE_AUTO_VACUUM(flags) - 1 : 2);
    }
    result = execute(db, "VACUUM \"%w\"", name, 0);
  }
  sqlite3_db_config(db, SQLITE_DBCONFIG_RESET_DATABASE, 0, NULL);
  if (result == SQLITE_OK && flags & TRUNCATE_WAL) {
    result = execute(db, "PRAGMA \"%w\".journal_mode=wal", name, 0);
  }
  return result;
}

/** CFNetwork empties its cache with it. */
SQLITE_API int sqlite3_file_control(sqlite3 *db, const char *name, int operation, void *argument) {
  const char *file = operation == TRUNCATE_DATABASE ? sqlite3_db_filename(db, name) : NULL;
  return file != NULL && *file ? truncateDatabase(db, name ? name : "main", argument ? *(int *) argument : 0) :
      unidbg_sqlite_file_control(db, name, operation, argument);
}
