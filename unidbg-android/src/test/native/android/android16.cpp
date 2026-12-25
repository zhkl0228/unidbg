// The functions of the system libraries of Android 16 that depend on its linker, and those that are new since Android 6.
// Each function gives a number of 1s, a digit for each check that holds.

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <link.h>
#include <locale.h>
#include <malloc.h>
#include <netdb.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include <atomic>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int combine(std::initializer_list<bool> checks) {
    int result = 0;
    for (bool check : checks) {
        result = result * 10 + (check ? 1 : 0);
    }
    return result;
}

thread_local int counter = 5;
thread_local std::string text = "text";
std::atomic<int> destroyed;

struct Destroyed {
    int value = 3;
    ~Destroyed() { destroyed += value; }
};
thread_local Destroyed with_destructor;

pthread_key_t key;
int key_destroyed;

void destroy_key(void *value) {
    key_destroyed = *(int *) value;
    free(value);
}

}  // namespace

extern "C" {

// The allocator, scudo: small and large blocks, and what it knows of them
int allocator() {
    char *small = (char *) malloc(100);
    memset(small, 1, 100);
    size_t usable = malloc_usable_size(small);
    small = (char *) realloc(small, 5000);
    bool kept = small[99] == 1;
    char *large = (char *) malloc(5 << 20);
    large[0] = 2;
    large[(5 << 20) - 1] = 3;
    char *grown = (char *) realloc(large, 6 << 20);
    bool grown_kept = grown[0] == 2 && grown[(5 << 20) - 1] == 3;
    void *aligned = nullptr;
    int r = posix_memalign(&aligned, 4096, 10000);
    char *zeroed = (char *) calloc(1000, 100);
    bool zero = true;
    for (int i = 0; i < 100000; i++) {
        zero &= zeroed[i] == 0;
    }
    std::vector<void *> blocks;
    for (int i = 0; i < 2000; i++) {
        blocks.push_back(malloc(i * 7 % 3000 + 1));
        memset(blocks.back(), i, i * 7 % 3000 + 1);
    }
    bool filled = true;
    for (int i = 0; i < 2000; i++) {
        filled &= *(unsigned char *) blocks[i] == (unsigned char) i;
        free(blocks[i]);
    }
    int result = combine({usable >= 100, kept, grown_kept, r == 0 && ((uintptr_t) aligned & 4095) == 0, zero, filled});
    free(small);
    free(grown);
    free(aligned);
    free(zeroed);
    return result;
}

// Loads and stores ignore the top byte of a pointer, which scudo depends on
int tagged_pointers() {
    static uint64_t values[2] __attribute__((aligned(16))) = {1, 2};
    auto *tagged = (uint64_t *) ((uintptr_t) values | 0x5aULL << 56);
    uint64_t *volatile pointer = tagged;
    bool read = pointer[0] == 1 && pointer[1] == 2;
    pointer[1] = 7;
    bool written = values[1] == 7;
    std::atomic<uint64_t> *atomic = (std::atomic<uint64_t> *) pointer;
    bool added = atomic->fetch_add(4) == 1 && values[0] == 5;
    uint64_t copy[2];
    memcpy(copy, pointer, 16);
    bool copied = copy[0] == 5 && copy[1] == 7;
    pointer[1] = 2;
    pointer[0] = 1;
    return combine({read, written, added, copied});
}

int thread_locals() {
    counter++;
    text += "s";
    bool main = counter == 6 && text == "texts" && with_destructor.value == 3;
    destroyed = 0;
    int in_thread = 0;
    std::string text_in_thread;
    std::thread thread([&] {
        counter += 10;
        text += "-thread";
        in_thread = counter;
        text_in_thread = text;
        with_destructor.value = 4;
    });
    thread.join();
    bool result = in_thread == 15 && text_in_thread == "text-thread";
    bool still = counter == 6 && text == "texts";
    counter = 5;
    text = "text";
    return combine({main, result, destroyed == 4, still});
}

static void *create_key(void *arg) {
    int *value = (int *) malloc(sizeof(int));
    *value = 42;
    pthread_setspecific(key, value);
    errno = ENOENT;
    bool same = errno == ENOENT && *(int *) pthread_getspecific(key) == 42;
    pthread_exit(same ? arg : nullptr);
}

// The thread runs in pthread_create, when AndroidResolver.patchThread has patched it.
int thread_result() {
    pthread_t thread;
    void *result = nullptr;
    int created = pthread_create(&thread, nullptr, [](void *arg) -> void * { return (void *) ((intptr_t) arg * 2); }, (void *) 21);
    int joined = pthread_join(thread, &result);
    return combine({created == 0, joined == 0, result == (void *) 42});
}

int threads() {
    pthread_key_create(&key, destroy_key);
    key_destroyed = 0;
    errno = 7;
    pthread_t thread;
    pthread_create(&thread, nullptr, create_key, (void *) 99);
    void *result = nullptr;
    int joined = pthread_join(thread, &result);
    bool own_errno = errno == 7;

    // The stack of the main thread, and of a thread with an attribute
    pthread_attr_t attr;
    void *base;
    size_t size;
    int local;
    int got = pthread_getattr_np(pthread_self(), &attr);
    pthread_attr_getstack(&attr, &base, &size);
    bool main_stack = got == 0 && (char *) &local >= (char *) base && (char *) &local < (char *) base + size;
    pthread_attr_destroy(&attr);

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    void *stack_result = nullptr;
    pthread_create(&thread, &attr, [](void *) -> void * {
        pthread_attr_t self;
        pthread_getattr_np(pthread_self(), &self);
        void *base;
        size_t size;
        pthread_attr_getstack(&self, &base, &size);
        char local[200 * 1024];
        memset(local, 1, sizeof(local));
        __asm__ volatile("" : : "r"(local) : "memory");
        return (void *) (size >= 256 * 1024 && local >= (char *) base && local + sizeof(local) <= (char *) base + size ? 1L : 2L);
    }, nullptr);
    pthread_join(thread, &stack_result);
    pthread_key_delete(key);
    return combine({joined == 0 && result == (void *) 99, own_errno, key_destroyed == 42, main_stack, stack_result == (void *) 1});
}

int locks() {
    std::mutex mutex;
    int shared = 0;
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; i++) {
        threads.emplace_back([&] {
            for (int n = 0; n < 100; n++) {
                std::lock_guard<std::mutex> lock(mutex);
                int value = shared;
                sched_yield();
                shared = value + 1;
            }
        });
    }
    for (std::thread &thread : threads) {
        thread.join();
    }

    static sem_t semaphore;
    sem_init(&semaphore, 0, 0);
    pthread_t detached;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&detached, &attr, [](void *) -> void * {
        sem_post(&semaphore);
        return nullptr;
    }, nullptr);
    int waited = sem_wait(&semaphore);

    static pthread_once_t once = PTHREAD_ONCE_INIT;
    static int calls;
    calls = 0;
    once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { calls++; });
    pthread_once(&once, [] { calls++; });

    timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 1000000;
    if (deadline.tv_nsec >= 1000000000) {
        deadline.tv_nsec -= 1000000000;
        deadline.tv_sec++;
    }
    pthread_mutex_t locked = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
    pthread_mutex_lock(&locked);
    int timed = pthread_cond_timedwait(&condition, &locked, &deadline);
    pthread_mutex_unlock(&locked);
    return combine({shared == 400, waited == 0, calls == 1, timed == ETIMEDOUT});
}

int exceptions() {
    bool caught = false;
    try {
        throw std::runtime_error("thrown");
    } catch (const std::exception &e) {
        caught = strcmp(e.what(), "thrown") == 0;
    }
    bool out_of_range = false;
    try {
        out_of_range = std::vector<int>(3).at(5) == 1;
    } catch (const std::out_of_range &) {
        out_of_range = true;
    }
    static jmp_buf environment;
    volatile int value = 1;
    int jumped = setjmp(environment);
    if (jumped == 0) {
        value = 2;
        longjmp(environment, 6);
    }
    return combine({caught, out_of_range, jumped == 6 && value == 2});
}

int linker() {
    void *libc = dlopen("libc.so", RTLD_NOW);
    bool symbol = dlsym(libc, "strlen") == (void *) strlen;
    dlerror();
    bool missing = dlsym(libc, "no_such_function") == nullptr && dlerror() != nullptr;
    Dl_info info;
    bool address = dladdr((void *) linker, &info) != 0 && strstr(info.dli_fname, "libandroid16.so") != nullptr && strcmp(info.dli_sname, "linker") == 0;
    int libraries = 0;
    dl_iterate_phdr([](dl_phdr_info *info, size_t, void *arg) {
        if (info->dlpi_name != nullptr && strstr(info->dlpi_name, "libc.so") != nullptr) {
            ++*(int *) arg;
        }
        return 0;
    }, &libraries);
    bool closed = dlclose(libc) == 0;
    bool no_library = dlopen("libnosuch.so", RTLD_NOW) == nullptr;
    return combine({libc != nullptr, symbol, missing, address, libraries == 1, closed, no_library});
}

int standard_streams() {
    char buffer[200];
    snprintf(buffer, sizeof(buffer), "%s|%5d|%-5s|%.3f|%a|%zu|%lc", "a", 42, "b", 3.14159, 1.0, (size_t) 7, L'c');
    bool formatted = strcmp(buffer, "a|   42|b    |3.142|0x1p+0|7|c") == 0;
    int number;
    char word[20];
    double real;
    bool scanned = sscanf("12 word 1.5", "%d %19s %lf", &number, word, &real) == 3 && number == 12 && strcmp(word, "word") == 0 && real == 1.5;
    const char *path = "/data/local/tmp/android16.txt";
    FILE *file = fopen(path, "w+");
    if (file == nullptr) {
        return combine({formatted, scanned, false});
    }
    fprintf(file, "line %d\nsecond\n", 1);
    rewind(file);
    char line[50];
    bool first = fgets(line, sizeof(line), file) != nullptr && strcmp(line, "line 1\n") == 0;
    char *allocated = nullptr;
    size_t capacity = 0;
    bool second = getline(&allocated, &capacity, file) == 7 && strcmp(allocated, "second\n") == 0;
    free(allocated);
    bool closed = fclose(file) == 0;
    struct stat status;
    bool size = stat(path, &status) == 0 && status.st_size == 14;
    unlink(path);
    printf("printf of Android 16: %s\n", buffer);
    fflush(stdout);
    char *memory = nullptr;
    size_t length = 0;
    FILE *stream = open_memstream(&memory, &length);
    fputs("memory", stream);
    fclose(stream);
    bool in_memory = length == 6 && strcmp(memory, "memory") == 0;
    free(memory);
    return combine({formatted, scanned, first, second, closed, size, in_memory});
}

int times() {
    time_t at = 1700000000;  // 2023-11-14 22:13:20 UTC
    tm utc;
    gmtime_r(&at, &utc);
    bool universal = utc.tm_year == 123 && utc.tm_mon == 10 && utc.tm_mday == 14 && utc.tm_hour == 22 && utc.tm_min == 13;
    setenv("TZ", "Asia/Shanghai", 1);
    tzset();
    tm local;
    localtime_r(&at, &local);
    bool shanghai = local.tm_mday == 15 && local.tm_hour == 6 && strcmp(local.tm_zone, "CST") == 0 && mktime(&local) == at;
    setenv("TZ", "America/New_York", 1);
    tzset();
    localtime_r(&at, &local);
    bool new_york = local.tm_mday == 14 && local.tm_hour == 17 && strcmp(local.tm_zone, "EST") == 0;
    unsetenv("TZ");
    tzset();
    char text[40];
    strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &utc);
    bool formatted = strcmp(text, "2023-11-14 22:13:20") == 0;
    timespec before, after;
    clock_gettime(CLOCK_MONOTONIC, &before);
    timespec pause = {0, 1000000};
    nanosleep(&pause, nullptr);
    clock_gettime(CLOCK_MONOTONIC, &after);
    bool slept = (after.tv_sec - before.tv_sec) * 1000000000L + after.tv_nsec - before.tv_nsec >= 1000000;
    return combine({universal, shanghai, new_york, formatted, slept});
}

int properties() {
    char value[PROP_VALUE_MAX];
    int length = __system_property_get("ro.build.version.sdk", value);
    bool sdk = length == 2 && strcmp(value, "36") == 0;
    bool level = android_get_device_api_level() == 36;
    const prop_info *info = __system_property_find("ro.build.version.release");
    std::string release;
    if (info != nullptr) {
        __system_property_read_callback(info, [](void *cookie, const char *, const char *value, uint32_t) {
            *(std::string *) cookie = value;
        }, &release);
    }
    bool missing = __system_property_get("no.such.property", value) == 0 && __system_property_find("no.such.property") == nullptr;
    return combine({sdk, level, release == "16", missing});
}

int others() {
    int written = __android_log_print(ANDROID_LOG_INFO, "android16", "a message %d", 1);
    unsigned char random[32] = {0};
    bool filled = getrandom(random, sizeof(random), 0) == 32 || errno == ENOSYS;
    arc4random_buf(random, sizeof(random));
    unsigned char packed[200];
    uLongf packed_size = sizeof(packed);
    std::string plain(1000, 'a');
    int r = compress(packed, &packed_size, (const Bytef *) plain.data(), plain.size());
    std::string unpacked(1000, 0);
    uLongf unpacked_size = unpacked.size();
    r |= uncompress((Bytef *) unpacked.data(), &unpacked_size, packed, packed_size);
    bool processors = sysconf(_SC_NPROCESSORS_CONF) >= 1 && get_nprocs() >= 1 && sysconf(_SC_PAGESIZE) == 4096;
    cpu_set_t set;
    bool affinity = sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) >= 1;
    addrinfo hints = {};
    hints.ai_flags = AI_NUMERICHOST;
    addrinfo *found = nullptr;
    int resolved = getaddrinfo("127.0.0.1", "80", &hints, &found);
    if (found != nullptr) {
        freeaddrinfo(found);
    }
    prctl(PR_SET_NAME, "renamed");
    char name[16];
    prctl(PR_GET_NAME, name);
    char got[16] = {0};
    int named = pthread_getname_np(pthread_self(), got, sizeof(got));
    return combine({written > 0, filled, r == Z_OK && unpacked == plain, processors, affinity, resolved == 0, strcmp(name, "renamed") == 0, named == 0 && strcmp(got, "renamed") == 0});
}

}  // extern "C"
