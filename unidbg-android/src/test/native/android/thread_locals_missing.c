// A thread local variable that no library has, see ThreadLocalsTest
extern __thread int nowhere;

int get_nowhere(void) {
  return nowhere;
}
