#include <pthread.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <TargetConditionals.h>

#include "io_test.h"

// SQLite of iOS 27, built from its sources. Each function returns 0, or the line that does not have the value. macOS 27 gives the same.

// What the library exports, but the header of the SDK leaves out
typedef struct sqlite3_session sqlite3_session;
void *sqlite3_preupdate_hook(sqlite3 *, void (*)(void *, sqlite3 *, int, const char *, const char *, sqlite3_int64, sqlite3_int64), void *);
int sqlite3_preupdate_count(sqlite3 *);
int sqlite3session_create(sqlite3 *, const char *, sqlite3_session **);
int sqlite3session_attach(sqlite3_session *, const char *);
int sqlite3session_changeset(sqlite3_session *, int *, void **);
void sqlite3session_delete(sqlite3_session *);
int sqlite3changeset_apply(sqlite3 *, int, void *, int (*)(void *, const char *), int (*)(void *, int, void *), void *);

#define DATABASE "/tmp/unidbg_sqlite.db"

static char text[4096];

/** Whether the query gives these rows, with | between the columns and a space between the rows. */
static bool gives(sqlite3 *db, const char *sql, const char *expected) {
  sqlite3_stmt *query;
  text[0] = 0;
  if (sqlite3_prepare_v2(db, sql, -1, &query, NULL)) {
    snprintf(text, sizeof(text), "%s", sqlite3_errmsg(db));
  } else {
    int result;
    while ((result = sqlite3_step(query)) == SQLITE_ROW) {
      strlcat(text, text[0] ? " " : "", sizeof(text));
      for (int i = 0; i < sqlite3_column_count(query); i++) {
        const char *value = (const char *) sqlite3_column_text(query, i);
        strlcat(text, i ? "|" : "", sizeof(text));
        strlcat(text, value ? value : "NULL", sizeof(text));
      }
    }
    if (result != SQLITE_DONE) {
      strlcat(text, sqlite3_errmsg(db), sizeof(text));
    }
    sqlite3_finalize(query);
  }
  if (!strcmp(text, expected)) {
    return true;
  }
  fprintf(stderr, "%s\n  gives %s\n  not   %s\n", sql, text, expected);
  return false;
}

static int run(sqlite3 *db, const char *sql) {
  return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static sqlite3 *open_memory() {
  sqlite3 *db;
  sqlite3_open(":memory:", &db);
  return db;
}

static void delete_files() {
  unlink(DATABASE);
  unlink(DATABASE "-wal");
  unlink(DATABASE "-shm");
  unlink(DATABASE "-journal");
}

static off_t size_of(const char *name) {
  struct stat status;
  return stat(name, &status) ? -1 : status.st_size;
}

API int library() {
  CHECK(sqlite3_libversion_number() == 3054000 && !strcmp(sqlite3_libversion(), "3.54.0") && sqlite3_threadsafe() == 2);
  CHECK(!strcmp(sqlite3_errstr(SQLITE_BUSY), "database is locked") && !strcmp(sqlite3_errstr(SQLITE_IOERR_READ), "disk I/O error"));
  CHECK(!strcmp(sqlite3_errstr(SQLITE_ROW), "another row available"));
  static const char *OPTIONS[] = {"ENABLE_FTS5", "ENABLE_COLUMN_METADATA", "ENABLE_SNAPSHOT", "ENABLE_SESSION", "ENABLE_UPDATE_DELETE_LIMIT",
    "ENABLE_CARRAY", "ENABLE_RTREE", "OMIT_LOAD_EXTENSION", "MAX_VARIABLE_NUMBER=500000", "THREADSAFE=2"};
  for (int i = 0; i < sizeof(OPTIONS) / sizeof(*OPTIONS); i++) {
    CHECK(sqlite3_compileoption_used(OPTIONS[i]));
  }
  CHECK(!strcmp(sqlite3_vfs_find(NULL)->zName, "unix"));
  sqlite3 *db = open_memory();
  CHECK(gives(db, "select sqlite_version(), typeof(sqlite_source_id())", "3.54.0|text"));
  // What Apple sets other than SQLite does
  CHECK(gives(db, "pragma cache_size", TARGET_OS_IPHONE ? "128" : "2000"));
  CHECK(gives(db, "pragma checkpoint_fullfsync", "1") && gives(db, "pragma secure_delete", "2"));
  CHECK(gives(db, "pragma legacy_alter_table", "1") && gives(db, "pragma journal_size_limit", "32768"));
  int defensive;
  CHECK(!sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, -1, &defensive) && defensive);
  CHECK(sqlite3_limit(db, SQLITE_LIMIT_VARIABLE_NUMBER, -1) == 500000 && sqlite3_limit(db, SQLITE_LIMIT_FUNCTION_ARG, -1) == 127);
  CHECK(gives(db, "select \"no column\"", "no column")); // SQLITE_DQS
  CHECK(sqlite3_prepare_v2(NULL, "select 1", -1, NULL, NULL) == SQLITE_MISUSE && sqlite3_step(NULL) == SQLITE_MISUSE);
  CHECK(!sqlite3_close(db) && !sqlite3_close(NULL));
  return 0;
}

API int statements() {
  sqlite3 *db = open_memory();
  sqlite3_stmt *insert, *query;
  const char *rest;
  CHECK(!run(db, "create table item(id integer primary key, name text not null collate nocase, data blob)"));
  CHECK(!sqlite3_prepare_v3(db, "insert into item(name, data) values(?1, :data); select 2", -1, SQLITE_PREPARE_PERSISTENT, &insert, &rest));
  CHECK(!strcmp(rest, " select 2") && sqlite3_bind_parameter_count(insert) == 2 && sqlite3_bind_parameter_index(insert, ":data") == 2);
  CHECK(!sqlite3_bind_text64(insert, 1, "first and more", 5, SQLITE_TRANSIENT, SQLITE_UTF8));
  CHECK(!sqlite3_bind_blob64(insert, 2, "\1\2\3", 3, SQLITE_STATIC));
  char *expanded = sqlite3_expanded_sql(insert);
  CHECK(!strcmp(expanded, "insert into item(name, data) values('first', x'010203');"));
  sqlite3_free(expanded);
  CHECK(!strcmp(sqlite3_normalized_sql(insert), "INSERT INTO item(name,data)VALUES(?,?);"));
  CHECK(sqlite3_step(insert) == SQLITE_DONE && !sqlite3_reset(insert) && sqlite3_last_insert_rowid(db) == 1);
  CHECK(!sqlite3_bind_text(insert, 1, "second", -1, SQLITE_STATIC) && !sqlite3_bind_zeroblob64(insert, 2, 4));
  CHECK(sqlite3_step(insert) == SQLITE_DONE && sqlite3_changes64(db) == 1 && sqlite3_total_changes64(db) == 2);
  sqlite3_reset(insert);
  sqlite3_clear_bindings(insert);
  CHECK(sqlite3_step(insert) == SQLITE_CONSTRAINT && sqlite3_extended_errcode(db) == SQLITE_CONSTRAINT_NOTNULL);
  CHECK(!strcmp(sqlite3_errmsg(db), "NOT NULL constraint failed: item.name"));
  CHECK(sqlite3_reset(insert) == SQLITE_CONSTRAINT_NOTNULL || sqlite3_errcode(db) == SQLITE_CONSTRAINT);
  CHECK(sqlite3_prepare_v2(db, "select nme from item", -1, &query, NULL) == SQLITE_ERROR && sqlite3_error_offset(db) == 7);

  CHECK(!sqlite3_prepare_v2(db, "select name as n, data from item where id = 2", -1, &query, NULL) && sqlite3_stmt_readonly(query));
  CHECK(!strcmp(sqlite3_column_name(query, 0), "n") && !strcmp(sqlite3_column_origin_name(query, 0), "name"));
  CHECK(!strcmp(sqlite3_column_table_name(query, 1), "item") && !strcmp(sqlite3_column_decltype(query, 1), "BLOB"));
  CHECK(sqlite3_step(query) == SQLITE_ROW && sqlite3_stmt_busy(query) && sqlite3_column_bytes(query, 1) == 4);
  sqlite3_value *kept = sqlite3_value_dup(sqlite3_column_value(query, 0));
  // The connection closes once its last statement is gone.
  CHECK(sqlite3_close(db) == SQLITE_BUSY && !sqlite3_close_v2(db));
  CHECK(sqlite3_step(query) == SQLITE_DONE && !sqlite3_finalize(query) && !sqlite3_finalize(insert));
  CHECK(!strcmp((const char *) sqlite3_value_text(kept), "second"));
  sqlite3_value_free(kept);
  return 0;
}

API int language() {
  sqlite3 *db = open_memory();
  CHECK(!run(db, "create table score(name text primary key, points int, twice int as (points * 2) stored) without rowid;"
                 "insert into score(name, points) values('a', 3), ('b', 1), ('c', 2)"));
  CHECK(gives(db, "select name, row_number() over (order by points), sum(points) over (order by name rows 1 preceding) from score order by name",
      "a|3|3 b|1|4 c|2|3"));
  CHECK(gives(db, "insert into score(name, points) values('a', 5), ('d', 9) on conflict(name) do update set points = points + excluded.points "
                  "returning name, points, twice", "a|8|16 d|9|18"));
  CHECK(gives(db, "update score set points = 0 where points > 0 order by points desc limit 1 returning name", "near \"returning\": syntax error"));
  CHECK(!run(db, "update score set points = 0 where points > 0 order by points desc limit 1") && gives(db, "select name from score where points = 0", "d"));
  CHECK(gives(db, "with recursive n(i) as (select 1 union all select i + 1 from n where i < 5) select group_concat(i, '-') from n", "1-2-3-4-5"));
  CHECK(gives(db, "select count(*) filter (where points > 1), string_agg(name, ',' order by points desc) from score", "2|a,c,b,d"));
  CHECK(gives(db, "select * from (values(1), (2)) a full join (values(2), (3)) b on a.column1 = b.column1", "1|NULL 2|2 NULL|3"));
  CHECK(run(db, "create table strict_one(a int) strict; insert into strict_one values('x')") == SQLITE_CONSTRAINT);
  CHECK(!strcmp(sqlite3_errmsg(db), "cannot store TEXT value in INT column strict_one.a"));
  CHECK(!run(db, "alter table score rename column points to value; alter table score drop column twice") && gives(db, "select max(value) from score", "8"));

  CHECK(gives(db, "select json_extract('{\"a\":[1,{\"b\":2.5}]}', '$.a[1].b'), '{\"a\":7}' ->> 'a', json('{\"x\" : 0x10, y:[1,],}')", "2.5|7|{\"x\":16,\"y\":[1]}"));
  CHECK(gives(db, "select key, value, type from json_each('{\"k\":true,\"l\":[1]}')", "k|1|true l|[1]|array"));
  CHECK(gives(db, "select json_group_array(name order by name desc), hex(jsonb('[1]')) from score", "[\"d\",\"c\",\"b\",\"a\"]|2B1331"));
  CHECK(gives(db, "select round(sqrt(2), 6), floor(-1.5), log2(8), mod(7, 3), round(pi(), 5)", "1.414214|-2.0|3.0|1.0|3.14159"));
  CHECK(gives(db, "select median(column1), percentile(column1, 25) from (values(1), (2), (3), (10))", "2.5|1.75"));
  CHECK(gives(db, "select unixepoch('2024-02-29 12:00:00'), strftime('%G-W%V-%u', '2024-12-30'), timediff('2024-03-01', '2024-02-01')",
      "1709208000|2025-W01-1|+0000-01-00 00:00:00.000"));
  CHECK(gives(db, "select concat_ws('-', 'a', null, 1), unhex('4142'), format('%,d', 1234567), iif(0, 'x')", "a-1|AB|1,234,567|NULL"));
  CHECK(gives(db, "select substr('abc', 0, 2)", TARGET_OS_IPHONE ? "ab" : "a")); // as SQLite once did
  CHECK(gives(db, "select length(uuid()), uuid_str('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'), ieee754(2.5)", "36|a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11|ieee754(5,-1)"));

  CHECK(!run(db, "create virtual table page using fts5(title, body, tokenize = 'porter unicode61');"
                 "insert into page values('Running', 'the dogs were running'), ('Sleeping', 'a dog sleeps, dog'), ('Älter', 'Straße')"));
  CHECK(gives(db, "select title, highlight(page, 1, '<', '>') from page where page match 'dog' order by rank", "Sleeping|a <dog> sleeps, <dog> Running|the <dogs> were running"));
  CHECK(gives(db, "select title from page where page match 'body: run* OR alter'", "Running Älter"));
  CHECK(!run(db, "create virtual table old_page using fts4(body); insert into old_page values('one two'), ('two three')"));
  CHECK(gives(db, "select docid, snippet(old_page, '[', ']') from old_page where body match 'two NOT one'", "2|[two] three"));
  CHECK(!run(db, "create virtual table area using rtree(id, x0, x1, y0, y1); insert into area values(1, 0, 10, 0, 10), (2, 20, 30, 20, 30)"));
  CHECK(gives(db, "select id from area where x0 < 5 and y1 > 5", "1"));
  return sqlite3_close(db);
}

static int changes_seen, traced;
static void on_change(void *info, sqlite3 *db, int operation, const char *database, const char *table, sqlite3_int64 old_row, sqlite3_int64 new_row) {
  changes_seen += operation == SQLITE_UPDATE && sqlite3_preupdate_count(db) == 2 && old_row == new_row;
}
static int on_trace(unsigned type, void *info, void *statement, void *detail) {
  traced += type == SQLITE_TRACE_STMT ? 1 : type == SQLITE_TRACE_ROW ? 10 : type == SQLITE_TRACE_PROFILE ? 100 : 1000;
  return 0;
}
static void reverse(sqlite3_context *context, int count, sqlite3_value **values) {
  int length = sqlite3_value_bytes(values[0]);
  const unsigned char *from = sqlite3_value_text(values[0]);
  char *reversed = sqlite3_malloc64(length + 1);
  for (int i = 0; i < length; i++) {
    reversed[i] = from[length - 1 - i];
  }
  sqlite3_result_text64(context, reversed, length, sqlite3_free, SQLITE_UTF8);
}

API int connections() {
  sqlite3 *db = open_memory(), *copy = open_memory();
  CHECK(!run(db, "create table t(a integer primary key, b text); insert into t values(1, 'one'), (2, 'two')"));
  CHECK(!sqlite3_create_function_v2(db, "reverse", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC, NULL, reverse, NULL, NULL, NULL) && gives(db, "select reverse(b) from t", "eno owt"));
  sqlite3_preupdate_hook(db, on_change, NULL);
  sqlite3_trace_v2(db, SQLITE_TRACE_STMT | SQLITE_TRACE_ROW | SQLITE_TRACE_PROFILE | SQLITE_TRACE_CLOSE, on_trace, NULL);
  changes_seen = traced = 0;
  CHECK(!run(db, "update t set b = b || '!'") && changes_seen == 2 && gives(db, "select b from t", "one! two!") && traced == 222);
  sqlite3_trace_v2(db, 0, NULL, NULL);
  sqlite3_preupdate_hook(db, NULL, NULL);

  sqlite3_backup *backup = sqlite3_backup_init(copy, "main", db, "main");
  CHECK(sqlite3_backup_step(backup, -1) == SQLITE_DONE && sqlite3_backup_pagecount(backup) == 2 && !sqlite3_backup_finish(backup) && gives(copy, "select count(*) from t", "2"));

  sqlite3_session *session;
  CHECK(!sqlite3session_create(db, "main", &session) && !sqlite3session_attach(session, NULL));
  CHECK(!run(db, "delete from t where a = 1; insert into t values(3, 'three'); update t set b = 'zwei' where a = 2"));
  int size;
  void *changes;
  CHECK(!sqlite3session_changeset(session, &size, &changes) && size > 0);
  sqlite3session_delete(session);
  CHECK(!sqlite3changeset_apply(copy, size, changes, NULL, NULL, NULL) && gives(copy, "select * from t", "2|zwei 3|three"));
  sqlite3_free(changes);

  sqlite3_int64 length;
  unsigned char *image = sqlite3_serialize(copy, "main", &length, 0);
  sqlite3 *third = open_memory();
  CHECK(length == 8192 && !strcmp((char *) image, "SQLite format 3"));
  CHECK(!sqlite3_deserialize(third, "main", image, length, length, SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE));
  CHECK(gives(third, "select b from t order by a desc", "three zwei"));

  int numbers[] = {3, 2, 7};
  sqlite3_stmt *query;
  CHECK(!sqlite3_prepare_v2(third, "select count(*) from t where a in carray(?)", -1, &query, NULL));
  CHECK(!sqlite3_carray_bind(query, 1, numbers, 3, SQLITE_CARRAY_INT32, SQLITE_STATIC) && sqlite3_step(query) == SQLITE_ROW && sqlite3_column_int(query, 0) == 2);
  sqlite3_finalize(query);
  sqlite3_blob *blob;
  char part[4] = "";
  CHECK(!sqlite3_blob_open(third, "main", "t", "b", 3, 1, &blob) && sqlite3_blob_bytes(blob) == 5 && !sqlite3_blob_write(blob, "TH", 2, 0) && !sqlite3_blob_read(blob, part, 3, 0));
  CHECK(!strcmp(part, "THr") && !sqlite3_blob_close(blob));
  return sqlite3_close(third) + sqlite3_close(copy) + sqlite3_close(db);
}

/** A database whose readers do not wait for the one that writes, which takes memory that is shared by file. */
API int write_ahead_log() {
  delete_files();
  sqlite3 *writer, *reader;
  CHECK(!sqlite3_open(DATABASE, &writer) && gives(writer, "pragma journal_mode = wal", "wal"));
  CHECK(!run(writer, "create table t(a); insert into t values(1)"));
  CHECK(!sqlite3_open_v2("file:" DATABASE "?mode=ro", &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, NULL));
  CHECK(!run(reader, "begin") && gives(reader, "select a from t", "1"));
  sqlite3_snapshot *snapshot;
  CHECK(!sqlite3_snapshot_get(reader, "main", &snapshot));
  CHECK(!run(writer, "insert into t values(2)") && gives(writer, "select a from t", "1 2") && gives(reader, "select a from t", "1"));
  CHECK(!run(reader, "commit") && gives(reader, "select a from t", "1 2"));
  CHECK(!run(reader, "begin") && !sqlite3_snapshot_open(reader, "main", snapshot) && gives(reader, "select a from t", "1") && !run(reader, "commit"));
  sqlite3_snapshot_free(snapshot);
  CHECK(run(reader, "insert into t values(3)") == SQLITE_READONLY);

  sqlite3 *second;
  CHECK(!sqlite3_open(DATABASE, &second) && !run(writer, "begin immediate") && run(second, "insert into t values(4)") == SQLITE_BUSY);
  CHECK(!strcmp(sqlite3_errmsg(second), "database is locked") && !run(writer, "commit") && !run(second, "insert into t values(4)"));
  int frames, done;
  CHECK(!sqlite3_wal_checkpoint_v2(writer, NULL, SQLITE_CHECKPOINT_PASSIVE, &frames, &done) && frames == done && frames >= 4);
  int persists = -1;
  CHECK(!sqlite3_file_control(writer, NULL, SQLITE_FCNTL_PERSIST_WAL, &persists));
#if TARGET_OS_IPHONE
  CHECK(persists == 1 && size_of(DATABASE "-shm") == 32768);
#endif
  CHECK(!sqlite3_close(second) && !sqlite3_close(reader) && !sqlite3_close(writer));
#if TARGET_OS_IPHONE
  CHECK(size_of(DATABASE) == 8192 && size_of(DATABASE "-wal") == 0 && size_of(DATABASE "-shm") == 32768); // they stay on iOS
#endif
  CHECK(!sqlite3_open(DATABASE, &writer) && gives(writer, "select group_concat(a) from t", "1,2,4") && gives(writer, "pragma journal_mode = delete", "delete"));
  CHECK(size_of(DATABASE "-wal") == -1 && gives(writer, "pragma integrity_check", "ok") && !sqlite3_close(writer));
  delete_files();
  return 0;
}

/** With a journal, which brings the old state back. */
API int journal() {
  delete_files();
  sqlite3 *db, *second;
  CHECK(!sqlite3_open_v2(DATABASE, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FILEPROTECTION_NONE, NULL));
  CHECK(!run(db, "create table t(a, b); create index i on t(b); begin; insert into t values(1, randomblob(100000))"));
  CHECK(size_of(DATABASE "-journal") > 0 && !run(db, "savepoint s; delete from t; rollback to s; commit"));
  CHECK(size_of(DATABASE "-journal") == -1 && size_of(DATABASE) > 200000);
  CHECK(!run(db, "begin; update t set b = ''") && !sqlite3_db_cacheflush(db) && !run(db, "rollback") && gives(db, "select a, length(b) from t", "1|100000"));
  CHECK(!sqlite3_open(DATABASE, &second) && !run(db, "begin exclusive"));
  CHECK(run(second, "select * from t") == SQLITE_BUSY && !run(db, "delete from t; commit; vacuum") && size_of(DATABASE) == 12288);
  CHECK(gives(second, "select count(*) from t", "0") && !sqlite3_close(second));
  CHECK(!run(db, "attach ':memory:' as other; create table other.o(x); insert into o values(5)") && gives(db, "select x from other.o", "5"));
  CHECK(gives(db, "pragma integrity_check", "ok") && !sqlite3_close(db));
  delete_files();
  return 0;
}

/** What CFNetwork empties its cache with, also when the file is damaged or another connection reads it. */
API int truncated() {
  delete_files();
  FILE *file = fopen(DATABASE, "w");
  for (int i = 0; i < 1000; i++) {
    fputs("no database ", file);
  }
  fclose(file);
  const int truncate = 101, flags = 0x8d; // SQLITE_TRUNCATE_JOURNALMODE_WAL, _AUTOVACUUM_INCREMENTAL and _FORCE of Apple
  sqlite3 *db, *reader;
  CHECK(!sqlite3_open(DATABASE, &db) && run(db, "create table t(a)") == SQLITE_NOTADB);
  CHECK(!sqlite3_file_control(db, NULL, truncate, (void *) &flags) && gives(db, "pragma journal_mode", "wal") && gives(db, "pragma auto_vacuum", "2"));
  CHECK(!run(db, "create table t(a); insert into t values(1); pragma user_version = 7") && gives(db, "select name from sqlite_master", "t"));

  CHECK(!sqlite3_open(DATABASE, &reader) && !run(reader, "begin") && gives(reader, "select a from t", "1"));
  CHECK(sqlite3_file_control(db, "main", truncate, NULL) == SQLITE_BUSY && gives(db, "select a from t", "1"));
  CHECK(!sqlite3_file_control(db, "main", truncate, (void *) &flags) && !run(reader, "commit"));
  CHECK(gives(db, "select name from sqlite_master", "") && gives(reader, "select name from sqlite_master", "") && gives(reader, "pragma user_version", "0"));
  CHECK(!sqlite3_close(reader) && !sqlite3_file_control(db, NULL, truncate, NULL) && gives(db, "pragma integrity_check", "ok") && !sqlite3_close(db));
  db = open_memory();
  CHECK(sqlite3_file_control(db, NULL, truncate, NULL) == SQLITE_NOTFOUND && !sqlite3_close(db));
  delete_files();
  return 0;
}

static void *insert_many(void *name) {
  sqlite3 *db;
  sqlite3_open(DATABASE, &db);
  sqlite3_busy_timeout(db, 20000);
  char sql[100];
  snprintf(sql, sizeof(sql), "insert into t values('%s')", (char *) name);
  long failed = 0;
  for (int i = 0; i < 20; i++) {
    failed += run(db, sql) != SQLITE_OK;
  }
  sqlite3_close(db);
  return (void *) failed;
}

/** Each thread has a connection of its own, and they wait for each other. */
API int threads() {
  delete_files();
  sqlite3 *db;
  CHECK(!sqlite3_open(DATABASE, &db) && gives(db, "pragma journal_mode = wal", "wal") && !run(db, "create table t(a)"));
  pthread_t first, second;
  void *failed[2];
  pthread_create(&first, NULL, insert_many, "x");
  pthread_create(&second, NULL, insert_many, "y");
  pthread_join(first, &failed[0]);
  pthread_join(second, &failed[1]);
  CHECK(!failed[0] && !failed[1] && gives(db, "select a, count(*) from t group by a", "x|20 y|20") && !sqlite3_close(db));
  delete_files();
  return 0;
}
