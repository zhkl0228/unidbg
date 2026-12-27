#include <errno.h>
#include <langinfo.h>
#include <limits.h>
#include <pthread.h>
#include <regex.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <unistd.h>

// Small functions of the C library

char *strchrnul(const char *text, int character) {
  char *found = strchr(text, character);
  return found ? found : (char *) text + strlen(text);
}

int strsignal_r(int signal, char *text, size_t size) {
  bool known = signal > 0 && signal < NSIG;
  int length = known ? snprintf(text, size, "%s: %d", sys_siglist[signal], signal) : snprintf(text, size, "Unknown signal: %d", signal);
  return !known ? EINVAL : size && (size_t) length >= size ? ERANGE : 0;
}

long long strtonum(const char *text, long long minimum, long long maximum, const char **error) {
  char *end;
  int before = errno;
  errno = 0;
  long long number = minimum > maximum ? 0 : strtoll(text, &end, 10);
  const char *message = NULL;
  if (minimum > maximum || end == text || *end) {
    message = "invalid";
  } else if (number < minimum || (errno == ERANGE && number == LLONG_MIN)) {
    message = "too small";
  } else if (number > maximum || errno == ERANGE) {
    message = "too large";
  }
  errno = !message ? before : strcmp(message, "invalid") == 0 ? EINVAL : ERANGE;
  if (error) {
    *error = message;
  }
  return message ? 0 : number;
}

static bool matches(const char *text, nl_item item) {
  regex_t expression;
  if (regcomp(&expression, nl_langinfo(item), REG_EXTENDED | REG_NOSUB) != 0) {
    return false;
  }
  bool matched = regexec(&expression, text, 0, NULL, 0) == 0;
  regfree(&expression);
  return matched;
}

int rpmatch(const char *answer) {
  return matches(answer, YESEXPR) ? 1 : matches(answer, NOEXPR) ? 0 : -1;
}

// The parts of a path, in the memory of the caller

static char *copy_part(char *part, const char *start, size_t length) {
  if (length >= MAXPATHLEN) {
    errno = ENAMETOOLONG;
    return NULL;
  }
  memmove(part, start, length);
  part[length] = 0;
  return part;
}

static size_t skip_back(const char *path, size_t length, bool slashes) {
  while (length > 0 && (path[length - 1] == '/') == slashes) {
    length--;
  }
  return length;
}

char *basename_r(const char *path, char *name) {
  size_t end = skip_back(path, strlen(path), true);
  if (end == 0) {
    return copy_part(name, *path ? "/" : ".", 1);
  }
  size_t start = skip_back(path, end, false);
  return copy_part(name, path + start, end - start);
}

char *dirname_r(const char *path, char *directory) {
  size_t end = skip_back(path, skip_back(path, strlen(path), true), false);
  if (end == 0) {
    return copy_part(directory, *path == '/' ? "/" : ".", 1);
  }
  end = skip_back(path, end, true);
  return end == 0 ? copy_part(directory, "/", 1) : copy_part(directory, path, end);
}

int ptsname_r(int terminal, char *name, size_t size) {
  if (!name) {
    errno = EINVAL;
    return -1;
  }
  const char *found = ptsname(terminal);
  if (!found) {
    return -1;
  }
  if (strlcpy(name, found, size) >= size) {
    errno = ERANGE;
    return -1;
  }
  return 0;
}

// A quick end of the program, which only runs the functions for it

struct handler {
  struct handler *next;
  void (*function)(void);
};

static struct handler *handlers;
static pthread_mutex_t handlers_mutex = PTHREAD_MUTEX_INITIALIZER;

int at_quick_exit(void (*function)(void)) {
  struct handler *handler = malloc(sizeof(*handler));
  if (!handler) {
    return 1;
  }
  handler->function = function;
  pthread_mutex_lock(&handlers_mutex);
  handler->next = handlers;
  handlers = handler;
  pthread_mutex_unlock(&handlers_mutex);
  return 0;
}

void quick_exit(int status) {
  for (struct handler *handler = handlers; handler; handler = handler->next) {
    handler->function();
  }
  _exit(status);
}
