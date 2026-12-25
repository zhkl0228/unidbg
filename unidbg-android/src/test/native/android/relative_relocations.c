// The relocations that only add the address of the library, packed to bitmaps with DT_RELR and with the DT_ANDROID_RELR
// that came before it, for RelocationsTest

static int values[64];

struct entry {
  int *first;
  long number;
  int *second;
};

#define ENTRY(i) {&values[i], i, &values[63 - (i)]}
#define ENTRIES_4(i) ENTRY(i), ENTRY(i + 1), ENTRY(i + 2), ENTRY(i + 3)
#define ENTRIES_16(i) ENTRIES_4(i), ENTRIES_4(i + 4), ENTRIES_4(i + 8), ENTRIES_4(i + 12)

static volatile struct entry entries[64] = {ENTRIES_16(0), ENTRIES_16(16), ENTRIES_16(32), ENTRIES_16(48)};

static volatile struct {
  int *before;
  char gap[5000];
  int *after;
} spread = {&values[1], {0}, &values[2]};

int relative_pointers() {
  int near = 1;
  for (int i = 0; i < 64; i++) {
    near &= entries[i].first == values + i && entries[i].number == i && entries[i].second == values + 63 - i;
  }
  return near * 10 + (spread.before == values + 1 && spread.after == values + 2);
}
