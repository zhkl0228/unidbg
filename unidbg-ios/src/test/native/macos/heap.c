#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <sys/mman.h>

#define COUNT 1000
#define SIZE 200000

#define PAGE 0x4000

/* Which pages there are, as malloc asks when it lists its blocks. */
static void print_pages(const char *name, const void *address, size_t size) {
    int pages[8] = {0};
    mach_vm_size_t count = 8;
    kern_return_t result = mach_vm_page_range_query(mach_task_self(), (mach_vm_address_t) address, size, (mach_vm_address_t) pages, &count);
    printf("%s %d:", name, result);
    for (mach_vm_size_t i = 0; i < count; i++) {
        printf(" %x", pages[i]);
    }
    printf("\n");
}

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

    char *memory = mmap(NULL, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    memory[0] = memory[PAGE] = 1;
    mprotect(memory + 2 * PAGE, PAGE, PROT_NONE);
    munmap(memory + 3 * PAGE, PAGE);
    print_pages("memory", memory + 1, 4 * PAGE - 1);
    print_pages("two", memory + 5, PAGE);
    print_pages("code", (const void *) ((uintptr_t) &main & -PAGE), PAGE);
    return 0;
}
