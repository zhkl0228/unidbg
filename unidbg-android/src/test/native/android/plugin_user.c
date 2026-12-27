// A library that needs that of plugin.c.
extern void record_event(char event);
extern int next_value(void);

int next_value_of_other(void) {
  return next_value();
}

__attribute__((constructor)) static void start(void) {
  record_event('S');
}

__attribute__((destructor)) static void end(void) {
  record_event('E');
}
