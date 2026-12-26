#include <algorithm>
#include <any>
#include <atomic>
#include <barrier>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <regex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <syncstream>
#include <thread>
#include <unordered_map>
#include <variant>
#include <vector>

// What programs in C++ take from libc++, which is that of LLVM here. Each function returns 0, or the line that does not have the
// value. build_cpp_library.sh builds it twice, as the headers use less of the library for an older system.

#define API extern "C" __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)

using namespace std::chrono_literals;

static bool is_near(double a, double b) {
  return a > b - 1e-9 && a < b + 1e-9;
}

API int streams() {
  std::stringstream stream;
  stream << 42 << ' ' << 1.5 << ' ' << std::hex << 255 << ' ' << std::boolalpha << true;
  CHECK(stream.str() == "42 1.5 ff true");
  int number;
  double fraction;
  stream >> std::dec >> number >> fraction;
  CHECK(number == 42 && is_near(fraction, 1.5));
  const char *path = "/tmp/cpp_streams";
  {
    std::ofstream out(path);
    out << "first\nsecond 7\n";
    CHECK(out.good());
  }
  std::ifstream in(path);
  std::string line, word;
  std::getline(in, line);
  in >> word >> number;
  CHECK(line == "first" && word == "second" && number == 7);
  CHECK(std::remove(path) == 0);
  CHECK(!std::ifstream(path));
  return 0;
}

API int strings() {
  std::string text = "abc";
  for (int i = 0; i < 100; i++) {
    text += std::to_string(i);
  }
  CHECK(text.size() == 193 && text.rfind("99") == 191 && std::stoi("-12") == -12 && is_near(std::stod("2.25"), 2.25));
  std::map<std::string, int> sorted;
  std::unordered_map<std::string, int> hashed;
  for (int i = 0; i < 1000; i++) {
    sorted[std::to_string(i)] = i;
    hashed[std::to_string(i)] = i;
  }
  CHECK(sorted.size() == 1000 && sorted.begin()->first == "0" && hashed.size() == 1000 && hashed["77"] == 77);
  CHECK(std::regex_match("ab12", std::regex("[a-z]+[0-9]+")));
  char digits[8];
  auto result = std::to_chars(digits, digits + 8, 12345);
  CHECK(std::string_view(digits, result.ptr - digits) == "12345");
  std::vector<int> numbers = {3, 1, 2};
  std::sort(numbers.begin(), numbers.end());
  CHECK(numbers == std::vector<int>({1, 2, 3}));
  return 0;
}

struct Shape {
  virtual ~Shape() = default;
};

struct Square : Shape {
};

API int exceptions() {
  int caught = 0;
  try {
    std::function<int(int)> empty;
    empty(1);
  } catch (const std::bad_function_call &) {
    caught++;
  }
  try {
    volatile std::size_t index = 5;
    (void) std::vector<int>(3).at(index);
  } catch (const std::out_of_range &e) {
    caught += e.what()[0] != 0;
  }
  try {
    std::stoi("x");
  } catch (const std::invalid_argument &) {
    caught++;
  }
  try {
    std::rethrow_exception(std::make_exception_ptr(std::system_error(std::make_error_code(std::errc::timed_out))));
  } catch (const std::system_error &e) {
    caught += e.code() == std::errc::timed_out && !e.code().message().empty();
  }
  Square square;
  Shape *shape = &square;
  CHECK(dynamic_cast<Square *>(shape) && std::uncaught_exceptions() == 0);
  try {
    std::any value = 1;
    (void) std::any_cast<std::string>(value);
  } catch (const std::bad_any_cast &) {
    caught++;
  }
  try {
    std::variant<int, std::string> value = 1;
    (void) std::get<1>(value);
  } catch (const std::bad_variant_access &) {
    caught++;
  }
  try {
    std::optional<int> value;
    (void) value.value();
  } catch (const std::bad_optional_access &) {
    caught++;
  }
  CHECK(caught == 7);
  return 0;
}

API int allocations() {
  struct alignas(64) Aligned {
    char bytes[64];
  };
  auto aligned = std::make_unique<Aligned>();
  CHECK((reinterpret_cast<std::uintptr_t>(aligned.get()) & 63) == 0);
  auto many = std::make_unique<Aligned[]>(3);
  CHECK((reinterpret_cast<std::uintptr_t>(many.get()) & 63) == 0);
  auto shared = std::make_shared<std::string>("a");
  std::weak_ptr<std::string> weak = shared;
  CHECK(shared.use_count() == 1 && weak.lock());
  shared.reset();
  CHECK(!weak.lock());
  volatile std::size_t huge = SIZE_MAX / 2;
  CHECK(!::operator new(huge, std::nothrow));
  try {
    ::operator delete(::operator new(huge));
    return __LINE__;
  } catch (const std::bad_alloc &) {
  }
  return 0;
}

// Threads

static const int ROUNDS = 200;

API int shared_mutexes() {
  static std::shared_mutex lock;
  static int readers, writers, most_readers, value;
  static bool wrong;
  static std::mutex counts;
  readers = writers = most_readers = value = 0;
  wrong = false;
  std::vector<std::thread> threads;
  for (int i = 0; i < 3; i++) {
    threads.emplace_back([] {
      for (int round = 0; round < ROUNDS; round++) {
        std::shared_lock<std::shared_mutex> reading(lock);
        {
          std::lock_guard<std::mutex> counting(counts);
          most_readers = std::max(most_readers, ++readers);
          wrong |= writers != 0;
        }
        std::this_thread::yield();
        std::lock_guard<std::mutex> counting(counts);
        readers--;
      }
    });
  }
  for (int i = 0; i < 2; i++) {
    threads.emplace_back([] {
      for (int round = 0; round < ROUNDS; round++) {
        std::unique_lock<std::shared_mutex> writing(lock);
        {
          std::lock_guard<std::mutex> counting(counts);
          wrong |= writers++ != 0 || readers != 0;
        }
        int old = value;
        std::this_thread::yield();
        value = old + 1;
        std::lock_guard<std::mutex> counting(counts);
        writers--;
      }
    });
  }
  for (auto &thread : threads) {
    thread.join();
  }
  CHECK(!wrong && value == 2 * ROUNDS && most_readers > 1);

  std::shared_lock<std::shared_mutex> reading(lock);
  bool shared = false, exclusive = true;
  std::thread([&] {
    if ((shared = lock.try_lock_shared())) {
      lock.unlock_shared();
    }
    exclusive = lock.try_lock();
  }).join();
  CHECK(shared && !exclusive);
  reading.unlock();
  CHECK(lock.try_lock());
  lock.unlock();
  return 0;
}

API int timed_mutexes() {
  static std::shared_timed_mutex lock;
  static std::timed_mutex timed;
  lock.lock();
  timed.lock();
  bool taken = false;
  std::thread([&] {
    auto start = std::chrono::steady_clock::now();
    taken = lock.try_lock_for(30ms) || lock.try_lock_shared_for(30ms) || timed.try_lock_for(30ms);
    taken |= std::chrono::steady_clock::now() - start < 89ms;
  }).join();
  CHECK(!taken);
  std::thread waiting([&] {
    taken = lock.try_lock_shared_for(10s);
    if (taken) {
      lock.unlock_shared();
    }
  });
  std::this_thread::sleep_for(20ms);
  lock.unlock();
  waiting.join();
  timed.unlock();
  CHECK(taken);
  return 0;
}

API int threads() {
  std::mutex lock;
  std::condition_variable changed;
  int turn = 0;
  std::thread other([&] {
    for (int i = 0; i < ROUNDS; i++) {
      std::unique_lock<std::mutex> locked(lock);
      changed.wait(locked, [&] { return turn % 2 == 1; });
      turn++;
      changed.notify_all();
    }
  });
  for (int i = 0; i < ROUNDS; i++) {
    std::unique_lock<std::mutex> locked(lock);
    changed.wait(locked, [&] { return turn % 2 == 0; });
    turn++;
    changed.notify_all();
  }
  other.join();
  CHECK(turn == 2 * ROUNDS);
  std::unique_lock<std::mutex> locked(lock);
  CHECK(changed.wait_for(locked, 20ms) == std::cv_status::timeout || turn);
  locked.unlock();

  auto future = std::async(std::launch::async, [] { return 6 * 7; });
  CHECK(future.wait_for(10s) == std::future_status::ready && future.get() == 42);
  std::promise<int> promise;
  auto result = promise.get_future();
  std::thread([&] {
    try {
      throw std::runtime_error("failed");
    } catch (...) {
      promise.set_exception(std::current_exception());
    }
  }).join();
  try {
    result.get();
    return __LINE__;
  } catch (const std::runtime_error &e) {
    CHECK(std::string(e.what()) == "failed");
  }
  static std::once_flag once;
  static int calls;
  std::thread first([] { std::call_once(once, [] { std::this_thread::sleep_for(10ms); calls++; }); });
  std::call_once(once, [] { std::this_thread::sleep_for(10ms); calls++; });
  first.join();
  CHECK(calls == 1);
  static thread_local std::string own = "own";
  own += "!";
  std::string others;
  std::thread([&] { others = own; }).join();
  CHECK(others == "own");
  return 0;
}

API int times() {
  auto day = std::chrono::system_clock::now();
  auto steady = std::chrono::steady_clock::now();
  std::this_thread::sleep_for(30ms);
  CHECK(std::chrono::steady_clock::now() - steady >= 30ms);
  auto passed = std::chrono::system_clock::now() - day;
  CHECK(passed >= 29ms && passed < 10s);
  CHECK(std::chrono::duration_cast<std::chrono::hours>(day.time_since_epoch()).count() > 24 * 365 * 50);
  return 0;
}

#if __ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__ >= 170000 || __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 140000

API int files() {
  namespace fs = std::filesystem;
  fs::path root = fs::temp_directory_path() / "cpp_files";
  fs::remove_all(root);
  CHECK(!fs::exists(root) && fs::create_directories(root / "a" / "b"));
  std::ofstream(root / "a" / "file.txt") << "12345";
  std::ofstream(root / "a" / "b" / "other") << "1";
  CHECK(fs::file_size(root / "a" / "file.txt") == 5 && fs::is_directory(root / "a") && fs::is_regular_file(root / "a/file.txt"));
  int entries = 0;
  for (const auto &entry : fs::recursive_directory_iterator(root)) {
    entries += entry.is_directory() ? 10 : 1;
  }
  CHECK(entries == 22);
  CHECK(fs::copy_file(root / "a/file.txt", root / "copy") && fs::file_size(root / "copy") == 5);
  fs::rename(root / "copy", root / "moved");
  CHECK(!fs::exists(root / "copy") && fs::exists(root / "moved"));
  fs::permissions(root / "moved", fs::perms::owner_read);
  CHECK((fs::status(root / "moved").permissions() & fs::perms::all) == fs::perms::owner_read);
  auto time = fs::last_write_time(root / "moved") - 24h;
  fs::last_write_time(root / "moved", time);
  CHECK(fs::last_write_time(root / "moved") == time);
  std::error_code error;
  CHECK(fs::file_size(root / "none", error) == static_cast<std::uintmax_t>(-1) && error == std::errc::no_such_file_or_directory);
  CHECK(fs::path("/x/y.tar.gz").extension() == ".gz" && fs::path("/x/./y/../z").lexically_normal() == "/x/z");
  CHECK(fs::remove_all(root) == 6 && !fs::exists(root));
  return 0;
}

API int formats() {
  CHECK(std::format("{:>5}|{:.3f}|{:#x}|{}", 42, 3.14159, 255, "x") == "   42|3.142|0xff|x");
  char digits[32];
  auto result = std::to_chars(digits, digits + 32, 0.1);
  CHECK(std::string_view(digits, result.ptr - digits) == "0.1");
  std::ostringstream stream;
  std::osyncstream(stream) << "whole";
  CHECK(stream.str() == "whole");
  std::pmr::monotonic_buffer_resource pool;
  std::pmr::vector<std::pmr::string> words(&pool);
  words.emplace_back("a word that is too long for the object of the string itself");
  CHECK(words[0].get_allocator().resource() == &pool);
  return 0;
}

API int atomic_waits() {
  std::atomic<int> value{0};
  std::atomic<int> seen{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 3; i++) {
    threads.emplace_back([&] {
      value.wait(0);
      seen += value;
    });
  }
  std::this_thread::sleep_for(30ms);
  int before = seen;
  value = 5;
  value.notify_all();
  for (auto &thread : threads) {
    thread.join();
  }
  CHECK(before == 0 && seen == 15);
  std::barrier meeting(3);
  std::atomic<int> phases{0};
  std::atomic<bool> wrong{false};
  threads.clear();
  for (int i = 0; i < 3; i++) {
    threads.emplace_back([&] {
      for (int round = 1; round <= 20; round++) {
        phases++;
        meeting.arrive_and_wait();
        wrong = wrong || phases < 3 * round;
        meeting.arrive_and_wait();
      }
    });
  }
  for (auto &thread : threads) {
    thread.join();
  }
  CHECK(!wrong && phases == 60);
  std::jthread stopped([](std::stop_token token) {
    while (!token.stop_requested()) {
      std::this_thread::yield();
    }
  });
  stopped.request_stop();
  stopped.join();
  return 0;
}

#endif
