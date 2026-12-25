// What libthread_locals_needed.so has for libthread_locals.so and the program thread_locals_program

extern __thread int needed_variable;
extern __thread int needed_zero;

int *needed_variable_address(void);

int needed_function(void);

// Of libthread_locals_fixed.so
int get_fixed(void);
void set_fixed(int value);
