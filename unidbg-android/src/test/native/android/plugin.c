// A library that dynamic_libraries.c loads from a file. It tells what happens to it with record_event, which that one has.
#include <stdlib.h>

extern void record_event(char event);
extern void record_arguments(int argc, char **argv, char **envp);

static int value = 41;

int next_value(void) {
  return ++value;
}

static void at_unload(void) {
  record_event('a');
}

__thread int plugin_variable = 3;

__attribute__((constructor)) static void start(int argc, char **argv, char **envp) {
  record_arguments(argc, argv, envp);
  atexit(at_unload); // of a library that dlclose unloads it runs then
  record_event('s');
}

__attribute__((destructor)) static void end(void) {
  record_event('e');
}
