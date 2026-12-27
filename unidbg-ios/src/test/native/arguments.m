#import <Foundation/Foundation.h>
#include <crt_externs.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>

// What an initializer and the main function of a program are given, for ProgramArgumentsTest. build_arguments.sh makes these of it:
// - libarguments_offsets.dylib, whose initializers are a table of offsets
// - libarguments_pointers.dylib (LATE), whose initializers are a table of pointers, which the first one loads
// - the program arguments (PROGRAM)

#define CHECK(condition) if (!(condition)) return __LINE__

struct ProgramVars {
  const void *header;
  int *argc;
  const char ***argv;
  const char ***environ;
  const char **name;
};

static struct {
  int argc;
  const char **argv, **envp, **apple;
  const struct ProgramVars *vars;
} given;

__attribute__((constructor)) static void initialize(int argc, const char **argv, const char **envp, const char **apple, const struct ProgramVars *vars) {
  given = (__typeof__(given)) {argc, argv, envp, apple, vars};
}

static int check(int argc, const char **argv, const char **envp, const char **apple) {
  char path[1024];
  uint32_t size = sizeof(path);
  CHECK(!_NSGetExecutablePath(path, &size) && !strcmp(argv[0], path));
  CHECK(!argv[argc] && envp == argv + argc + 1); // the runtime of Go relies on that
  bool found = false;
  while (*envp) {
    found |= !strcmp(*envp++, "ARGUMENTS_TEST=a=b");
  }
  CHECK(found && !strcmp(getenv("ARGUMENTS_TEST"), "a=b"));
  CHECK(apple == envp + 1);
  bool prefix = NSProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 9;
  CHECK([@(apple[0]) isEqual:[prefix ? @"executable_path=" : @"" stringByAppendingString:@(path)]]);
  CHECK(!strcmp(getprogname(), @(path).lastPathComponent.UTF8String));
  return 0;
}

static int check_given(void) {
  CHECK(*given.vars->argc == *_NSGetArgc() && *given.vars->argv == (const char **) *_NSGetArgv());
  CHECK(*given.vars->environ == (const char **) *_NSGetEnviron() && *given.vars->name == getprogname());
  CHECK(given.vars->header == _NSGetMachExecuteHeader());
  return check(given.argc, given.argv, given.envp, given.apple);
}

#if defined(PROGRAM)

int main(int argc, const char **argv, const char **envp, const char **apple) {
  CHECK(argc == 3 && !strcmp(argv[1], "-one") && !strcmp(argv[2], "zwei ü"));
  CHECK(*_NSGetArgc() == argc && (const char **) *_NSGetArgv() == argv);
  NSArray *arguments = NSProcessInfo.processInfo.arguments;
  CHECK(arguments.count == 3 && [arguments[2] isEqual:@"zwei ü"]);
  CHECK([[NSUserDefaults.standardUserDefaults stringForKey:@"one"] isEqual:@"zwei ü"]);
  return check(argc, argv, envp, apple) ?: check_given();
}

#elif defined(LATE)

int arguments_late(void) {
  return check_given();
}

#else

int arguments_given(void) {
  CHECK(given.argc == 1 && *_NSGetArgc() == 1 && (const char **) *_NSGetArgv() == given.argv);
  return check_given();
}

int arguments_dlopen(void) {
  void *library = dlopen("@rpath/libarguments_pointers.dylib", RTLD_NOW);
  CHECK(library);
  return ((int (*)(void)) dlsym(library, "arguments_late"))();
}

#endif
