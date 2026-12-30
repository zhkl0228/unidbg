#include <stddef.h>

/* Memory for code, which stays. The size is a multiple of 8 and less than a page. */
__attribute__((visibility("hidden")))
void *allocate_code(size_t size);
