#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>

#include "io_test.h"

// The values are those of a volume with HFSX, which iOS 7 has: build_file_stat.sh tells how to run it on a Mac.
// Each function returns 0, or the line that does not have the value.

#ifndef ROOT
#define ROOT "/tmp"
#endif

#define DIRECTORY ROOT "/file_stat"
#define FILE_A DIRECTORY "/a"
#define FILE_B DIRECTORY "/b"
#define SUB DIRECTORY "/sub"

#define ENTRY_SIZE 34 // what each entry counts for the size of a directory

static struct stat status;

static struct stat *stat_of(const char *path) {
  memset(&status, 0x55, sizeof(status));
  return stat(path, &status) == 0 ? &status : NULL;
}

static struct stat *stat_of_fd(int fd) {
  memset(&status, 0x55, sizeof(status));
  return fstat(fd, &status) == 0 ? &status : NULL;
}

static void clean() {
  unlink(FILE_A);
  unlink(FILE_B);
  rmdir(SUB);
  rmdir(DIRECTORY);
}

static int fresh() {
  clean();
  return mkdir(DIRECTORY, 0777) == 0;
}

static int create(const char *path, int mode) {
  return open(path, O_RDWR | O_CREAT | O_EXCL, mode);
}

API int stat_modes() {
  CHECK(fresh());
  CHECK(stat_of(DIRECTORY)->st_mode == (S_IFDIR | 0755));
  EXPECT(022, umask(027));
  int fd = create(FILE_A, 0666);
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 0640));
  CHECK(stat_of_fd(fd)->st_mode == (S_IFREG | 0640));
  EXPECT(027, umask(022));
  close(open(FILE_A, O_RDWR | O_CREAT, 0600)); // which is there already
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 0640));
  close(create(FILE_B, 07777));
  CHECK(stat_of(FILE_B)->st_mode == (S_IFREG | 0755));
  EXPECT(0, mkdir(SUB, 01751));
  CHECK(stat_of(SUB)->st_mode == (S_IFDIR | 0751));

  EXPECT(0, chmod(FILE_A, 04711));
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 04711));
  CHECK(stat_of_fd(fd)->st_mode == (S_IFREG | 04711));
  EXPECT(0, chmod(FILE_A, 0107600));
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 07600));
  EXPECT(0, fchmod(fd, 0));
  CHECK(stat_of(FILE_A)->st_mode == S_IFREG);
  EXPECT(0, chmod(SUB, 01777));
  CHECK(stat_of(SUB)->st_mode == (S_IFDIR | 01777));
  close(fd);
  clean();
  return 0;
}

API int stat_access() {
  CHECK(fresh());
  close(create(FILE_A, 0600));
  EXPECT(0, access(FILE_A, F_OK));
  EXPECT(0, access(FILE_A, R_OK | W_OK));
  EXPECT(-EACCES, access(FILE_A, X_OK));
  EXPECT(0, chmod(FILE_A, 0700));
  EXPECT(0, access(FILE_A, X_OK));
  EXPECT(0, access(DIRECTORY, X_OK));
  EXPECT(-ENOENT, access(FILE_B, F_OK));
  EXPECT(-ENOTDIR, access(FILE_A "/x", F_OK));
  clean();
  return 0;
}

API int stat_owner() {
  CHECK(fresh());
  int fd = create(FILE_A, 0644);
  CHECK(stat_of(FILE_A)->st_uid == getuid());
  gid_t group = stat_of(DIRECTORY)->st_gid;
  CHECK(stat_of(FILE_A)->st_gid == group);
  EXPECT(0, chown(FILE_A, -1, getgid()));
  EXPECT(0, fchown(fd, getuid(), -1));
  CHECK(stat_of(FILE_A)->st_uid == getuid());
  CHECK(stat_of(FILE_A)->st_gid == getgid());
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 0644));
  close(fd);
  clean();
  return 0;
}

API int stat_flags() {
  CHECK(fresh());
  int fd = create(FILE_A, 0644);
  CHECK(stat_of(FILE_A)->st_flags == 0);
  EXPECT(0, chflags(FILE_A, UF_HIDDEN));
  CHECK(stat_of(FILE_A)->st_flags == UF_HIDDEN);
  CHECK(stat_of_fd(fd)->st_flags == UF_HIDDEN);
  EXPECT(0, fchflags(fd, UF_NODUMP | UF_OPAQUE));
  CHECK(stat_of(FILE_A)->st_flags == (UF_NODUMP | UF_OPAQUE));
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 0644));
  EXPECT(0, chflags(FILE_A, 0));
  CHECK(stat_of(FILE_A)->st_flags == 0);
  EXPECT(0, chflags(DIRECTORY, UF_HIDDEN));
  CHECK(stat_of(DIRECTORY)->st_flags == UF_HIDDEN);
  close(fd);
  clean();
  return 0;
}

API int stat_sizes() {
  start();
  CHECK(fresh());
  CHECK(stat_of(DIRECTORY)->st_size == 2 * ENTRY_SIZE);
  CHECK(status.st_nlink == 2 && status.st_blocks == 0 && status.st_blksize == 4096);
  int fd = create(FILE_A, 0644);
  CHECK(stat_of(FILE_A)->st_size == 0 && status.st_blocks == 0);
  CHECK(status.st_nlink == 1 && status.st_blksize == 4096 && status.st_rdev == 0 && status.st_gen == 0);
  EXPECT(1, write(fd, data, 1));
  CHECK(stat_of(FILE_A)->st_size == 1 && status.st_blocks == 8);
  EXPECT(4095, write(fd, data, 4095));
  CHECK(stat_of(FILE_A)->st_size == 4096 && status.st_blocks == 8);
  EXPECT(1, write(fd, data, 1));
  CHECK(stat_of_fd(fd)->st_size == 4097 && status.st_blocks == 16);
  EXPECT(0, ftruncate(fd, 100000));
  CHECK(stat_of(FILE_A)->st_size == 100000 && status.st_blocks == 200);
  CHECK(stat_of(DIRECTORY)->st_size == 3 * ENTRY_SIZE && status.st_nlink == 2);
  EXPECT(0, mkdir(SUB, 0755));
  CHECK(stat_of(DIRECTORY)->st_size == 4 * ENTRY_SIZE && status.st_nlink == 3);
  EXPECT(0, chmod(FILE_A, 0600)); // which adds nothing to the directory
  CHECK(stat_of(DIRECTORY)->st_size == 4 * ENTRY_SIZE && status.st_nlink == 3);
  close(fd);
  clean();
  return 0;
}

static ino_t number_of(const char *path) {
  return stat_of(path)->st_ino;
}

API int stat_numbers() {
  CHECK(fresh());
  int fd = create(FILE_A, 0600);
  close(create(FILE_B, 0644));
  EXPECT(0, mkdir(SUB, 0755));
  ino_t a = number_of(FILE_A), b = number_of(FILE_B), sub = number_of(SUB), directory = number_of(DIRECTORY);
  CHECK(a != b && a != sub && a != directory && b != sub && b != directory && sub != directory);
  CHECK(stat_of_fd(fd)->st_ino == a);
  CHECK(number_of(FILE_A) == a);
  dev_t device = status.st_dev;
  CHECK(stat_of(SUB)->st_dev == device);

  int seen = 0;
  DIR *dir = opendir(DIRECTORY);
  for (struct dirent *entry; (entry = readdir(dir)) != NULL;) {
    if (strcmp(entry->d_name, ".") == 0) {
      CHECK(entry->d_ino == directory && entry->d_type == DT_DIR);
      seen |= 1;
    } else if (strcmp(entry->d_name, "..") == 0) {
      CHECK(entry->d_ino == number_of(ROOT) && entry->d_type == DT_DIR);
      seen |= 2;
    } else if (strcmp(entry->d_name, "a") == 0) {
      CHECK(entry->d_ino == a && entry->d_type == DT_REG);
      seen |= 4;
    } else if (strcmp(entry->d_name, "b") == 0) {
      CHECK(entry->d_ino == b && entry->d_type == DT_REG);
      seen |= 8;
    } else {
      CHECK(strcmp(entry->d_name, "sub") == 0 && entry->d_ino == sub && entry->d_type == DT_DIR);
      seen |= 16;
    }
  }
  closedir(dir);
  CHECK(seen == 31);

  // A file has its number and its mode under another name
  EXPECT(0, rename(FILE_A, FILE_B));
  CHECK(number_of(FILE_B) == a && status.st_mode == (S_IFREG | 0600));
  CHECK(stat_of_fd(fd)->st_ino == a && status.st_nlink == 1);
  close(create(FILE_A, 0644));
  CHECK(number_of(FILE_A) != a && number_of(FILE_A) != b);
  close(fd);
  clean();
  return 0;
}

static int is_now(struct timespec time) {
  return labs(time.tv_sec - (long) (millis() / 1000)) <= 2;
}

API int stat_times() {
  CHECK(fresh());
  int fd = create(FILE_A, 0644);
  CHECK(is_now(stat_of(FILE_A)->st_mtimespec) && is_now(status.st_atimespec) && is_now(status.st_ctimespec) && is_now(status.st_birthtimespec));
  long now = millis() / 1000;
  struct timeval times[] = {{now - 1000, 0}, {now - 2000, 0}};
  EXPECT(0, utimes(FILE_A, times));
  CHECK(stat_of(FILE_A)->st_atimespec.tv_sec == now - 1000 && status.st_mtimespec.tv_sec == now - 2000);
  CHECK(is_now(status.st_ctimespec) && status.st_birthtimespec.tv_sec == now - 2000); // it cannot be made after that
  times[0].tv_sec = times[1].tv_sec = now + 1000;
  EXPECT(0, futimes(fd, times));
  CHECK(stat_of_fd(fd)->st_atimespec.tv_sec == now + 1000 && status.st_mtimespec.tv_sec == now + 1000);
  CHECK(status.st_birthtimespec.tv_sec == now - 2000);
  EXPECT(0, utimes(FILE_A, NULL));
  CHECK(is_now(stat_of(FILE_A)->st_mtimespec) && is_now(status.st_atimespec) && status.st_birthtimespec.tv_sec == now - 2000);
  times[1].tv_sec = now - 5000;
  EXPECT(0, utimes(DIRECTORY, times));
  CHECK(stat_of(DIRECTORY)->st_mtimespec.tv_sec == now - 5000 && status.st_atimespec.tv_sec == now + 1000);
  close(fd);
  clean();
  return 0;
}

struct times {
  u_int32_t length;
  fsobj_id_t id;
  struct timespec birth, modify;
} __attribute__((packed));

API int stat_attributes() {
  CHECK(fresh());
  close(create(FILE_A, 0644));
  struct attrlist list = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_OBJID | ATTR_CMN_CRTIME | ATTR_CMN_MODTIME};
  struct times times;
  memset(&times, 0x55, sizeof(times));
  EXPECT(0, getattrlist(FILE_A, &list, &times, sizeof(times), 0));
  CHECK(times.length == sizeof(times));
  CHECK(times.id.fid_objno == number_of(FILE_A) && times.id.fid_generation == 0);
  CHECK(times.birth.tv_sec == status.st_birthtimespec.tv_sec && times.modify.tv_sec == status.st_mtimespec.tv_sec);
  CHECK(is_now(times.birth) && is_now(times.modify));

  long now = millis() / 1000;
  struct timespec set[] = {{now - 7000, 0}, {now - 6000, 0}};
  list.commonattr = ATTR_CMN_CRTIME | ATTR_CMN_MODTIME;
  EXPECT(0, setattrlist(FILE_A, &list, set, sizeof(set), 0));
  CHECK(stat_of(FILE_A)->st_birthtimespec.tv_sec == now - 7000 && status.st_mtimespec.tv_sec == now - 6000);
  list.commonattr = ATTR_CMN_MODTIME;
  EXPECT(0, setattrlist(FILE_A, &list, set, sizeof(*set), 0));
  CHECK(stat_of(FILE_A)->st_mtimespec.tv_sec == now - 7000);

  u_int32_t access[2];
  list.commonattr = ATTR_CMN_USERACCESS;
  EXPECT(0, getattrlist(FILE_A, &list, access, sizeof(access), 0));
  CHECK(access[0] == sizeof(access) && access[1] == (R_OK | W_OK));
  EXPECT(0, chmod(FILE_A, 0755));
  EXPECT(0, getattrlist(FILE_A, &list, access, sizeof(access), 0));
  CHECK(access[1] == (R_OK | W_OK | X_OK));
  EXPECT(0, getattrlist(DIRECTORY, &list, access, sizeof(access), 0));
  CHECK(access[1] == (R_OK | W_OK | X_OK));
  clean();
  return 0;
}

API int stat_deleted() {
  CHECK(fresh());
  int fd = create(FILE_A, 0640);
  EXPECT(3, write(fd, "abc", 3));
  EXPECT(0, chflags(FILE_A, UF_HIDDEN));
  ino_t number = number_of(FILE_A);
  EXPECT(0, unlink(FILE_A));
  EXPECT(-ENOENT, stat(FILE_A, &status));
  CHECK(stat_of_fd(fd)->st_nlink == 0 && status.st_ino == number && status.st_mode == (S_IFREG | 0640));
  CHECK(status.st_size == 3 && status.st_flags == UF_HIDDEN && is_now(status.st_mtimespec) && is_now(status.st_birthtimespec));
  EXPECT(0, fchmod(fd, 0600));
  EXPECT(0, fchflags(fd, 0));
  CHECK(stat_of_fd(fd)->st_mode == (S_IFREG | 0600) && status.st_flags == 0);
  EXPECT(-ENOATTR, fgetxattr(fd, "name", NULL, 0, 0, 0));
  EXPECT(0, fsetxattr(fd, "name", "value", 5, 0, 0));
  EXPECT(5, fgetxattr(fd, "name", NULL, 0, 0, 0));
  struct timeval times[] = {{1000, 0}, {2000, 0}};
  EXPECT(0, futimes(fd, times));
  CHECK(stat_of_fd(fd)->st_mtimespec.tv_sec == 2000 && status.st_atimespec.tv_sec == 1000 && status.st_birthtimespec.tv_sec == 2000);
  close(create(FILE_A, 0644)); // which is another one
  CHECK(stat_of(FILE_A)->st_flags == 0 && status.st_mode == (S_IFREG | 0644) && status.st_ino != number);
  close(fd);

  EXPECT(0, mkdir(SUB, 0711));
  fd = open(SUB, O_RDONLY);
  EXPECT(0, rmdir(SUB));
  CHECK(stat_of_fd(fd)->st_nlink == 2 && status.st_mode == (S_IFDIR | 0711) && status.st_size == 2 * ENTRY_SIZE);
  close(fd);
  clean();
  return 0;
}

API int stat_errors() {
  CHECK(fresh());
  EXPECT(-ENOENT, stat(FILE_A, &status));
  EXPECT(-ENOENT, lstat(FILE_A, &status));
  EXPECT(-ENOENT, chmod(FILE_A, 0600));
  EXPECT(-ENOENT, chown(FILE_A, -1, -1));
  EXPECT(-ENOENT, chflags(FILE_A, 0));
  EXPECT(-ENOENT, utimes(FILE_A, NULL));
  EXPECT(-ENOENT, readlink(FILE_A, buffer, sizeof(buffer)));
  close(create(FILE_A, 0644));
  EXPECT(-ENOTDIR, stat(FILE_A "/x", &status));
  EXPECT(-EINVAL, readlink(FILE_A, buffer, sizeof(buffer)));
  EXPECT(-EBADF, fstat(99, &status));
  EXPECT(-EBADF, fchmod(99, 0600));
  EXPECT(-EBADF, fchown(99, -1, -1));
  EXPECT(-EBADF, fchflags(99, 0));
  EXPECT(-EBADF, futimes(99, NULL));
  EXPECT(-EBADF, fsetxattr(99, "name", "value", 5, 0, 0));
  int fds[2];
  EXPECT(0, pipe(fds));
  EXPECT(-EINVAL, fchmod(fds[0], 0600));
  EXPECT(-EINVAL, fchown(fds[0], -1, -1));
  EXPECT(-EINVAL, fchflags(fds[0], 0));
  EXPECT(-EINVAL, futimes(fds[0], NULL));
  close_both(fds);
  int kq = kqueue();
  EXPECT(-EINVAL, fchmod(kq, 0600));
  EXPECT(-EINVAL, fchown(kq, -1, -1));
  close(kq);
  clean();
  return 0;
}

API int stat_xattr() {
  CHECK(fresh());
  int fd = create(FILE_A, 0640);
  EXPECT(0, listxattr(FILE_A, NULL, 0, 0));
  EXPECT(-ENOATTR, getxattr(FILE_A, "test.b", NULL, 0, 0, 0));
  EXPECT(-ENOATTR, removexattr(FILE_A, "test.b", 0));
  EXPECT(-ENOATTR, setxattr(FILE_A, "test.b", "value", 5, 0, XATTR_REPLACE));
  EXPECT(0, setxattr(FILE_A, "test.b", "value", 5, 0, XATTR_CREATE));
  EXPECT(-EEXIST, setxattr(FILE_A, "test.b", "other", 5, 0, XATTR_CREATE));
  EXPECT(0, fsetxattr(fd, "test.a", "first", 6, 0, 0));
  EXPECT(-EINVAL, setxattr(FILE_A, "test.b", "value", 5, 1, 0));
  EXPECT(-EINVAL, getxattr(FILE_A, "test.b", buffer, 5, 1, 0));
  EXPECT(5, getxattr(FILE_A, "test.b", NULL, 0, 0, 0));
  EXPECT(-ERANGE, getxattr(FILE_A, "test.b", buffer, 4, 0, 0));
  EXPECT(5, fgetxattr(fd, "test.b", buffer, 100, 0, 0));
  CHECK(memcmp(buffer, "value", 5) == 0);
  EXPECT(14, listxattr(FILE_A, NULL, 0, 0));
  EXPECT(-ERANGE, listxattr(FILE_A, buffer, 13, 0));
  EXPECT(14, flistxattr(fd, buffer, 14, 0));
  CHECK(memcmp(buffer, "test.a\0test.b", 14) == 0);
  EXPECT(0, setxattr(FILE_A, "test.b", "ab", 2, 0, XATTR_REPLACE));
  EXPECT(2, getxattr(FILE_A, "test.b", buffer, 100, 0, 0));
  EXPECT(0, fremovexattr(fd, "test.a", 0));
  EXPECT(-ENOATTR, fgetxattr(fd, "test.a", buffer, 100, 0, 0));
  EXPECT(0, chmod(FILE_A, 0604));
  EXPECT(2, getxattr(FILE_A, "test.b", NULL, 0, 0, 0)); // which the mode leaves alone
  CHECK(stat_of(FILE_A)->st_mode == (S_IFREG | 0604) && status.st_flags == 0);
  EXPECT(0, setxattr(DIRECTORY, "test.d", "d", 1, 0, 0));
  EXPECT(1, getxattr(DIRECTORY, "test.d", buffer, 1, 0, 0));
  close(fd);
  clean();
  return 0;
}

static int same_volume(fsid_t one, fsid_t other) {
  return one.val[0] == other.val[0] && one.val[1] == other.val[1];
}

// Every call gives the same number for a volume
API int stat_volumes() {
  CHECK(fresh());
  int fd = create(FILE_A, 0600), pipes[2], sockets[2];
  struct statfs volume, by_file, list[64];
  EXPECT(0, statfs(DIRECTORY, &volume));
  EXPECT(0, fstatfs(fd, &by_file));
  CHECK(same_volume(volume.f_fsid, by_file.f_fsid) && strcmp(volume.f_mntonname, by_file.f_mntonname) == 0);
  CHECK(stat_of(FILE_A)->st_dev == volume.f_fsid.val[0] && stat_of(DIRECTORY)->st_dev == volume.f_fsid.val[0]);
  CHECK(volume.f_bsize == 4096 && volume.f_blocks > volume.f_bfree && volume.f_bfree >= volume.f_bavail && volume.f_bavail > 0 && volume.f_files > volume.f_ffree);
  CHECK(strncmp(volume.f_fstypename, "hfs", 3) == 0 && strncmp(volume.f_mntfromname, "/dev/disk", 9) == 0 && volume.f_mntonname[0] == '/');

  struct attrlist attributes = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_DEVID | ATTR_CMN_FSID};
  struct {
    uint32_t size;
    dev_t device;
    fsid_t volume;
  } values = {0};
  EXPECT(0, getattrlist(DIRECTORY, &attributes, &values, sizeof(values), FSOPT_NOFOLLOW));
  CHECK(values.size == 16 && values.device == status.st_dev && same_volume(values.volume, volume.f_fsid));

  int count = getfsstat(NULL, 0, MNT_NOWAIT), found = 0;
  CHECK(count > 1 && getfsstat(list, sizeof(list[0]), MNT_NOWAIT) == 1 && getfsstat(list, sizeof(list), MNT_NOWAIT) == count);
  for (int i = 0; i < count; i++) {
    found += same_volume(list[i].f_fsid, volume.f_fsid) && strcmp(list[i].f_mntonname, volume.f_mntonname) == 0;
  }
  CHECK(found == 1 && strcmp(list[0].f_mntonname, "/") == 0 && !same_volume(list[0].f_fsid, volume.f_fsid));

  EXPECT(-ENOENT, statfs(FILE_B, &volume));
  EXPECT(-EBADF, fstatfs(99, &volume));
  pipe(pipes);
  socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
  EXPECT(-EINVAL, fstatfs(pipes[0], &volume));
  EXPECT(-EINVAL, fstatfs(sockets[0], &volume));
  int all[] = {fd, pipes[0], pipes[1], sockets[0], sockets[1]};
  for (int i = 0; i < 5; i++) {
    close(all[i]);
  }
  clean();
  return 0;
}

// Not on every volume: a file of a device has these on a Mac as well
API int stat_devices() {
  CHECK(stat_of("/dev/null")->st_mode == (S_IFCHR | 0666) && status.st_rdev == makedev(3, 2) && status.st_size == 0 && status.st_nlink == 1);
  CHECK(stat_of("/dev/urandom")->st_mode == (S_IFCHR | 0666) && minor(status.st_rdev) == 1);
  EXPECT(0, access("/dev/random", R_OK));
  int fd = open("/dev/null", O_RDWR);
  CHECK(stat_of_fd(fd)->st_mode == (S_IFCHR | 0666) && status.st_blocks == 0);
  EXPECT(3, write(fd, "abc", 3));
  EXPECT(0, read(fd, buffer, 3));
  close(fd);
  return 0;
}
