# SQLite

`resources/ios/override/usr/lib/libsqlite3.dylib` goes over the one of iOS 7.1.2 for 64-bit programs. `build.sh` builds it on a
Mac with Xcode, out of the sources of SQLite. Apple does not publish its own.

| | |
| --- | --- |
| Source | <https://sqlite.org/2026/sqlite-src-3540000.zip>, whose SHA-256 is in `build.sh` |
| License | Public domain |
| Version | 3.54.0, which is what the header of the SDK, iOS 27.2 and macOS 27 have too |
| Options | `options.h`, those that `pragma compile_options` tells on iOS 27.2 |
| Change | `persistent_wal.patch`: the files of a write-ahead log stay when a database is closed, as on iOS |

`apple.c` has what the library of iOS adds: the functions `uuid` and `ieee754` of SQL, which are extensions of SQLite, some that
iOS 7.1.2 exports for the frameworks of Apple, and the operation of `sqlite3_file_control` that empties a database, which `CFNetwork`
uses for its cache. The branch `apple-osx` of <https://github.com/sqlite/sqlite> has what Apple changed up to 2020, among it the
patch and that operation.

## Why

iOS 7.1.2 has 3.7.13, of 2012.

- Programs for newer systems call functions that it does not have, such as `sqlite3_close_v2`, `sqlite3_prepare_v3`,
  `sqlite3_errstr`, `sqlite3_bind_text64` and `sqlite3_expanded_sql`.
- It does not know the SQL of today: `with`, window functions, `on conflict do update`, `returning`, partial indexes, the
  functions for JSON, FTS5. A database with one of these in its schema does not even open there.

## What is different from that of iOS

- What Apple has not published is missing: encryption (`sqlite3_key` and the pragmas for it), the functions that take a block
  (`sqlite3_exec_b`, `sqlite3_bind_blob_b`), `sqlite3_csv_init`, and `_sqlite3_lockstate`, `_sqlite3_db_clone` and the like. No header
  of the SDK declares them.
- The flags `SQLITE_OPEN_FILEPROTECTION_...` of `sqlite3_open_v2` are accepted, but the files get the class that any other gets.

`SQLiteTest` checks it, with what iOS 27.2 and macOS 27 give.
