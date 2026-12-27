// The working directory, symbolic links and hard links. Every function gives a number whose digits tell what happened;
// LinksTest expects what Linux gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>

#ifndef TMP
#define TMP "/data/local/tmp/links"
#endif
#define ROOT "../../../../../../../.."

#ifndef AT_SYMLINK_FOLLOW
#define AT_SYMLINK_FOLLOW 0x400
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif

// Some of them are not in the C library of Android 4.4.
static int symlink_at(const char *target, int fd, const char *path) { return syscall(__NR_symlinkat, target, fd, path); }
static int link_at(int fd, const char *path, int fd2, const char *path2, int flags) { return syscall(__NR_linkat, fd, path, fd2, path2, flags); }
static int read_link_at(int fd, const char *path, char *buffer, size_t size) { return syscall(__NR_readlinkat, fd, path, buffer, size); }
static int set_times_at(int fd, const char *path, const struct timespec *times, int flags) { return syscall(__NR_utimensat, fd, path, times, flags); }

// Whether a call failed with this errno.
static int failed(int result, int expected) {
  return result == -1 && errno == expected;
}

static void put(const char *path, const char *content) {
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
  write(fd, content, strlen(content));
  close(fd);
}

// Whether the file at the path has this content.
static int has(const char *path, const char *content) {
  char buffer[64];
  int fd = open(path, O_RDONLY);
  int length = read(fd, buffer, sizeof(buffer));
  close(fd);
  return length == (int) strlen(content) && memcmp(buffer, content, length) == 0;
}

static int leads(const char *path, const char *target) {
  char buffer[128];
  int length = readlink(path, buffer, sizeof(buffer));
  return length == (int) strlen(target) && memcmp(buffer, target, length) == 0;
}

static int is_open_as(int fd, const char *name) {
  char path[32];
  snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
  return leads(path, name);
}

static int in(const char *directory) {
  char buffer[128];
  return getcwd(buffer, sizeof(buffer)) == buffer && strcmp(buffer, directory) == 0;
}

static int mode_of(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 ? st.st_mode : -1;
}

static int link_mode_of(const char *path) {
  struct stat st;
  return lstat(path, &st) == 0 ? st.st_mode : -1;
}

static long long number_of(const char *path) {
  struct stat st;
  return lstat(path, &st) == 0 ? (long long) st.st_ino : -1;
}

static int links_of(const char *path) {
  struct stat st;
  return lstat(path, &st) == 0 ? (int) st.st_nlink : -1;
}

static void delete_tree(const char *path) {
  DIR *dir = opendir(path);
  for (struct dirent *entry; dir != NULL && (entry = readdir(dir)) != NULL;) {
    char child[256];
    snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
    if (entry->d_type == DT_DIR && entry->d_name[0] != '.') delete_tree(child); else unlink(child);
  }
  if (dir != NULL) closedir(dir);
  rmdir(path);
}

// A new directory to work in, which becomes the working one.
static void enter(const char *name) {
  char path[128];
  umask(022);
  mkdir(TMP, 0755);
  snprintf(path, sizeof(path), TMP "/%s", name);
  delete_tree(path); // of an earlier run
  mkdir(path, 0755);
  chdir(path);
  put("file", "content");
  mkdir("dir", 0755);
  mkdir("dir/sub", 0755);
  put("dir/sub/inner", "inner");
}

int working_directory() {
  enter("cwd");
  int result = in(TMP "/cwd");
  result = result * 10 + (chdir("dir/sub/") == 0 && in(TMP "/cwd/dir/sub") && has("inner", "inner") && has("./../sub//inner", "inner"));
  result = result * 10 + (chdir("../..") == 0 && in(TMP "/cwd") && chdir(ROOT) == 0 && in("/") && chdir(TMP "/cwd") == 0);
  result = result * 10 + (failed(chdir("missing"), ENOENT) && failed(chdir(""), ENOENT) && failed(chdir("file"), ENOTDIR) && failed(syscall(__NR_chdir, NULL), EFAULT) && in(TMP "/cwd"));
  int dir = open("dir", O_RDONLY | O_DIRECTORY), file = open("file", O_RDONLY);
  result = result * 10 + (fchdir(dir) == 0 && in(TMP "/cwd/dir") && failed(fchdir(1000), EBADF) && failed(fchdir(file), ENOTDIR) && has("sub/inner", "inner"));
  char small[8], buffer[128];
  result = result * 10 + (failed(syscall(__NR_getcwd, small, sizeof(small)), ERANGE) && failed(syscall(__NR_getcwd, small, 0), ERANGE)
      && syscall(__NR_getcwd, buffer, sizeof(buffer)) == (long) strlen(TMP "/cwd/dir") + 1);
  result = result * 10 + (leads("/proc/self/cwd", TMP "/cwd/dir") && has("/proc/self/cwd/sub/inner", "inner"));
  mkdir("made", 0700);
  put("made/new", "new");
  result = result * 10 + (mode_of(TMP "/cwd/dir/made") == (S_IFDIR | 0700) && has(TMP "/cwd/dir/made/new", "new") && rename("made/new", "../moved") == 0
      && has(TMP "/cwd/moved", "new") && unlink("../moved") == 0 && rmdir("made") == 0);
  chdir("..");
  return result * 10 + (is_open_as(open("dir/./sub/../sub/inner", O_RDONLY), TMP "/cwd/dir/sub/inner") && is_open_as(open(".", O_RDONLY), TMP "/cwd"));
}

// The working directory gets another name, or none.
int lost_directory() {
  enter("lost");
  chdir("dir");
  int result = rename("../dir", "../other") == 0 && in(TMP "/lost/other") && has("sub/inner", "inner");
  mkdir("gone", 0755);
  chdir("gone");
  result = result * 10 + (rmdir("../gone") == 0);
  char buffer[128];
  result = result * 10 + (getcwd(buffer, sizeof(buffer)) == NULL && errno == ENOENT);
  result = result * 10 + (leads("/proc/self/cwd", TMP "/lost/other/gone (deleted)"));
  return result * 10 + failed(open("missing", O_RDONLY), ENOENT);
}

static void make_links() {
  symlink("file", "relative");
  symlink(TMP "/links/file", "absolute");
  symlink("dir/sub", "directory");
  symlink("nowhere", "dangling");
}

int make_symbolic_links() {
  enter("make");
  int result = symlink("file", "relative") == 0 && symlink("nowhere", "dangling") == 0;
  result = result * 10 + (failed(symlink("file", "relative"), EEXIST) && failed(symlink("x", "file"), EEXIST) && failed(symlink("x", "dir"), EEXIST) && failed(symlink("x", "dangling"), EEXIST));
  result = result * 10 + (failed(symlink("file", "file/link"), ENOTDIR) && failed(symlink("file", "slash/"), ENOENT));
  result = result * 10 + (failed(symlink("", "empty"), ENOENT) && failed(symlink("file", ""), ENOENT));
  result = result * 10 + (failed(symlink_at(NULL, AT_FDCWD, "null"), EFAULT) && failed(symlink_at("file", AT_FDCWD, NULL), EFAULT));
  char buffer[32];
  result = result * 10 + (leads("relative", "file") && leads("dangling", "nowhere") && failed(readlink("file", buffer, sizeof(buffer)), EINVAL)
      && failed(readlink("dir", buffer, sizeof(buffer)), EINVAL) && failed(readlink("missing", buffer, sizeof(buffer)), ENOENT));
  struct stat st;
  result = result * 10 + (lstat("dangling", &st) == 0 && st.st_mode == (S_IFLNK | 0777) && st.st_size == 7 && st.st_nlink == 1 && failed(stat("dangling", &st), ENOENT));
  return result * 10 + (failed(read_link_at(AT_FDCWD, "relative", buffer, 0), EINVAL));
}

int follow_symbolic_links() {
  enter("links");
  make_links();
  int result = has("relative", "content") && has("absolute", "content") && has("directory/inner", "inner") && failed(open("dangling", O_RDONLY), ENOENT);
  // the parent of what the link leads to, not of the link
  result = result * 10 + (has("directory/../sub/inner", "inner") && has("directory/../../file", "content") && failed(open("directory/../file", O_RDONLY), ENOENT));
  char buffer[PATH_MAX];
  result = result * 10 + (realpath("directory/inner", buffer) == buffer && strcmp(buffer, TMP "/links/dir/sub/inner") == 0);
  result = result * 10 + (is_open_as(open("absolute", O_RDONLY), TMP "/links/file") && is_open_as(open("directory/inner", O_RDONLY), TMP "/links/dir/sub/inner"));
  result = result * 10 + (chdir("directory") == 0 && in(TMP "/links/dir/sub") && chdir("../..") == 0 && in(TMP "/links"));
  struct stat st;
  result = result * 10 + (mode_of("directory") == (S_IFDIR | 0755) && link_mode_of("directory") == (S_IFLNK | 0777) && link_mode_of("directory/") == (S_IFDIR | 0755)
      && failed(lstat("relative/", &st), ENOTDIR) && failed(lstat("file/", &st), ENOTDIR));
  put("dangling", "made");
  result = result * 10 + (has("nowhere", "made") && leads("dangling", "nowhere"));
  symlink("second", "first");
  symlink("first", "second");
  result = result * 10 + (failed(open("first", O_RDONLY), ELOOP) && failed(open("first/x", O_RDONLY), ELOOP) && failed(chdir("first"), ELOOP) && failed(access("first", F_OK), ELOOP));
  return result * 10 + (failed(stat("first", &st), ELOOP) && lstat("first", &st) == 0 && failed(open("first", O_RDWR | O_CREAT, 0644), ELOOP) && failed(chmod("first", 0600), ELOOP));
}

int open_symbolic_links() {
  enter("open");
  make_links();
  int result = failed(open("relative", O_RDONLY | O_NOFOLLOW), ELOOP) && failed(open("directory", O_RDONLY | O_NOFOLLOW), ELOOP) && failed(open("dangling", O_RDONLY | O_NOFOLLOW), ELOOP);
  result = result * 10 + (failed(open("directory", O_RDONLY | O_NOFOLLOW | O_DIRECTORY), ENOTDIR) && failed(open("relative", O_RDONLY | O_DIRECTORY), ENOTDIR));
  result = result * 10 + (failed(open("dangling", O_RDWR | O_CREAT | O_EXCL, 0644), EEXIST) && failed(open("dangling", O_RDWR | O_CREAT | O_NOFOLLOW, 0644), ELOOP));
  result = result * 10 + (open("file", O_RDONLY | O_NOFOLLOW) != -1 && open("directory/inner", O_RDONLY | O_NOFOLLOW) != -1 && failed(open("directory", O_RDWR), EISDIR));
  result = result * 10 + (failed(open("missing/", O_RDWR | O_CREAT, 0644), EISDIR) && failed(open("file/", O_RDONLY), ENOTDIR) && failed(open("dir/", O_RDONLY | O_CREAT, 0644), EISDIR) && failed(rmdir("directory/"), ENOTDIR));
  int link = open("relative", O_PATH | O_NOFOLLOW);
  struct stat st;
  char buffer[32];
  result = result * 10 + (fstat(link, &st) == 0 && st.st_mode == (S_IFLNK | 0777) && st.st_size == 4);
  result = result * 10 + (is_open_as(link, TMP "/open/relative") && failed(read(link, buffer, 1), EBADF));
  return result * 10 + (read_link_at(link, "", buffer, sizeof(buffer)) == 4 && memcmp(buffer, "file", 4) == 0);
}

// The calls for a name do not follow the link that it is.
int rename_symbolic_links() {
  enter("names");
  make_links();
  int result = failed(mkdir("relative", 0755), EEXIST) && failed(mkdir("dangling", 0755), EEXIST);
  result = result * 10 + (failed(rmdir("directory"), ENOTDIR) && unlink("directory") == 0 && has("dir/sub/inner", "inner"));
  result = result * 10 + (rename("relative", "renamed") == 0 && leads("renamed", "file") && has("file", "content"));
  result = result * 10 + (rename("renamed", "absolute") == 0 && leads("absolute", "file") && failed(access("renamed", F_OK), ENOENT));
  put("other", "other");
  char buffer[32];
  result = result * 10 + (rename("other", "absolute") == 0 && failed(readlink("absolute", buffer, sizeof(buffer)), EINVAL) && has("absolute", "other") && has("file", "content"));
  result = result * 10 + (failed(rename("dangling", "dir"), EISDIR) && failed(rename("dir", "dangling"), ENOTDIR));
  result = result * 10 + (truncate("absolute", 2) == 0 && has("absolute", "ot"));
  symlink("dir", "link");
  return result * 10 + (rename("link/sub", "link/sub2") == 0 && has("dir/sub2/inner", "inner") && unlink("link/sub2/inner") == 0 && rmdir("link/sub2") == 0 && failed(access("dir/sub2", F_OK), ENOENT));
}

static int set_time(const char *path, int flags) {
  struct timespec times[2] = {{1000000000, 5000}, {1100000000, 7000}};
  return set_times_at(AT_FDCWD, path, times, flags);
}

int symbolic_link_status() {
  enter("status");
  make_links();
  struct stat st;
  int result = lchown("relative", getuid(), getgid()) == 0 && lchown("dangling", getuid(), getgid()) == 0 && failed(chown("dangling", getuid(), getgid()), ENOENT) && failed(lchown("missing", 0, 0), ENOENT);
  result = result * 10 + (chmod("relative", 0600) == 0 && mode_of("file") == (S_IFREG | 0600) && link_mode_of("relative") == (S_IFLNK | 0777));
  result = result * 10 + (set_time("relative", AT_SYMLINK_NOFOLLOW) == 0 && lstat("relative", &st) == 0 && st.st_mtime == 1100000000 && stat("relative", &st) == 0 && st.st_mtime != 1100000000);
  result = result * 10 + (set_time("relative", 0) == 0 && lstat("file", &st) == 0 && st.st_mtime == 1100000000 && failed(set_time("dangling", 0), ENOENT));
  result = result * 10 + (failed(set_time("relative", 1), EINVAL) && failed(access("dangling", F_OK), ENOENT));
  return result * 10 + (number_of("relative") != number_of("file") && stat("relative", &st) == 0 && (long long) st.st_ino == number_of("file"));
}

int hard_links() {
  enter("hard");
  chmod("file", 0644);
  int result = link("file", "second") == 0 && number_of("file") == number_of("second") && links_of("file") == 2 && links_of("second") == 2;
  put("second", "changed");
  result = result * 10 + (has("file", "changed") && chmod("second", 0600) == 0 && mode_of("file") == (S_IFREG | 0600));
  result = result * 10 + (failed(link("file", "second"), EEXIST) && failed(link("missing", "third"), ENOENT) && failed(link("dir", "third"), EPERM));
  result = result * 10 + (failed(link("", "third"), ENOENT) && failed(link("file", ""), ENOENT) && failed(link("file", "file/third"), ENOTDIR));
  // two names of one file: it does nothing
  result = result * 10 + (rename("file", "second") == 0 && has("file", "changed") && links_of("second") == 2);
  int fd = open("file", O_RDONLY);
  struct stat st;
  result = result * 10 + (link("second", "dir/third") == 0 && fstat(fd, &st) == 0 && st.st_nlink == 3);
  result = result * 10 + (unlink("file") == 0 && links_of("second") == 2 && fstat(fd, &st) == 0 && st.st_nlink == 2 && has("dir/third", "changed"));
  int third = open("dir/third", O_RDONLY);
  result = result * 10 + (unlink("second") == 0 && unlink("dir/third") == 0 && fstat(fd, &st) == 0 && st.st_nlink == 0 && st.st_mode == (S_IFREG | 0600));
  return result * 10 + (is_open_as(third, TMP "/hard/dir/third (deleted)"));
}

// One of the names gets another file.
int replace_hard_link() {
  enter("replace");
  put("other", "other");
  int result = link("file", "second") == 0 && rename("other", "file") == 0;
  result = result * 10 + (has("file", "other") && has("second", "content"));
  return result * 10 + (links_of("file") == 1 && links_of("second") == 1 && number_of("file") != number_of("second"));
}

// The calls with the descriptor of a directory.
int link_at_directory() {
  enter("at");
  int dir = open("dir", O_RDONLY | O_DIRECTORY), file = open("file", O_RDONLY);
  char buffer[32], path[32];
  struct stat st;
  int result = symlink_at("sub/inner", dir, "link") == 0 && leads("dir/link", "sub/inner") && has("dir/link", "inner") && read_link_at(dir, "link", buffer, sizeof(buffer)) == 9;
  result = result * 10 + (failed(symlink_at("x", 1000, "link"), EBADF) && failed(symlink_at("x", file, "link"), ENOTDIR) && symlink_at("x", 1000, TMP "/at/absolute") == 0 && leads("absolute", "x"));
  result = result * 10 + (fstatat(dir, "link", &st, 0) == 0 && st.st_mode == (S_IFREG | 0644) && fstatat(dir, "link", &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_mode == (S_IFLNK | 0777)
      && failed(fstatat(dir, "link", &st, 1), EINVAL));
  result = result * 10 + (link_at(dir, "sub/inner", AT_FDCWD, "hard", 0) == 0 && links_of("hard") == 2 && has("hard", "inner"));
  // without the flag it is the link that gets another name
  result = result * 10 + (link_at(dir, "link", dir, "link2", 0) == 0 && leads("dir/link2", "sub/inner"));
  result = result * 10 + (link_at(dir, "link", dir, "inner2", AT_SYMLINK_FOLLOW) == 0 && links_of("dir/inner2") == 3 && has("dir/inner2", "inner"));
  result = result * 10 + (failed(link_at(dir, "link", dir, "link3", 1), EINVAL) && failed(link_at(1000, "link", dir, "link3", 0), EBADF) && failed(link_at(dir, "link", 1000, "link3", 0), EBADF));
  snprintf(path, sizeof(path), "/proc/self/fd/%d", file);
  result = result * 10 + (link_at(AT_FDCWD, path, dir, "opened", AT_SYMLINK_FOLLOW) == 0 && has("dir/opened", "content"));
  return result * 10 + (mkdirat(dir, "made", 0700) == 0 && unlinkat(dir, "made", AT_REMOVEDIR) == 0 && renameat(dir, "link", AT_FDCWD, "moved") == 0 && leads("moved", "sub/inner"));
}

#ifdef MAIN
#define RUN(name) printf(#name " %d\n", name())
int main() {
  RUN(working_directory); RUN(lost_directory); RUN(make_symbolic_links); RUN(follow_symbolic_links); RUN(open_symbolic_links);
  RUN(rename_symbolic_links); RUN(symbolic_link_status); RUN(hard_links); RUN(replace_hard_link); RUN(link_at_directory);
  return 0;
}
#endif
