#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define COUNT 1000
#define SIZE 200000

/* Frees more blocks than the ring has entries that malloc gives the kernel memory back with, and uses all of them again. */
int main(void) {
    static char *blocks[COUNT];
    for (int round = 0; round < 3; round++) {
        for (int i = 0; i < COUNT; i++) {
            blocks[i] = malloc(SIZE + i * 16);
            blocks[i][0] = (char) i;
            blocks[i][SIZE - 1] = (char) (i >> 8);
        }
        for (int i = 0; i < COUNT; i++) {
            if (blocks[i][0] != (char) i || blocks[i][SIZE - 1] != (char) (i >> 8)) {
                return 1;
            }
        }
        for (int i = 0; i < COUNT; i++) {
            free(blocks[(i * 2) % COUNT + (i * 2) / COUNT]);
        }
        for (int i = 0; i < COUNT; i++) {
            blocks[i] = calloc(1, SIZE);
            for (size_t k = 0; k < SIZE; k += 4096) {
                if (blocks[i][k] != 0) {
                    return 2;
                }
            }
        }
        for (int i = 0; i < COUNT; i++) {
            free(blocks[i]);
        }
    }
    printf("heap\n");
    return 0;
}
