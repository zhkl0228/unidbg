#ifndef MESSAGES_H
#define MESSAGES_H

#include <stdarg.h>
#include <stdint.h>

/** What a message of the log is made with. */
struct arguments {
  const uint8_t *encoded; // as the compiler lays them out: for each its kind and size, then the value. NULL for the list
  int count; // of the encoded ones
  va_list list;
  int error; // for %m
};

/** Gives the text, to be freed. */
char *make_message(const char *format, struct arguments *arguments);

#endif
