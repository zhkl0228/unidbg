#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <mutex>
#include <regex>
#include <thread>
#include <vector>

struct Base {
    virtual ~Base() = default;
    virtual const char *name() { return "base"; }
};

struct Derived : Base {
    const char *name() override { return "derived"; }
};

static thread_local int local = 5;

static void files() {
    std::filesystem::path directory = "/tmp/unidbg_macos_cpp";
    std::filesystem::create_directories(directory / "a/b");
    std::ofstream(directory / "a/file") << "line 1\nline 2\n";
    std::ifstream in(directory / "a/file");
    std::string line;
    int lines = 0;
    while (std::getline(in, line)) {
        lines++;
    }
    std::cout << "lines " << lines << " size " << std::filesystem::file_size(directory / "a/file") << std::endl;
    auto entries = std::distance(std::filesystem::recursive_directory_iterator(directory), {});
    std::cout << "entries " << entries << " removed " << std::filesystem::remove_all(directory) << std::endl;
}

int main() {
    try {
        throw std::runtime_error("thrown");
    } catch (const std::exception &e) {
        std::cout << "caught " << e.what() << std::endl;
    }
    std::unique_ptr<Base> base = std::make_unique<Derived>();
    std::cout << base->name() << " " << (dynamic_cast<Derived *>(base.get()) != nullptr) << std::endl;

    std::mutex mutex;
    int sum = 0;
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; i++) {
        threads.emplace_back([&, i] {
            local += i;
            std::lock_guard<std::mutex> lock(mutex);
            sum += local;
        });
    }
    for (std::thread &thread : threads) {
        thread.join();
    }
    std::cout << "threads " << sum << " " << local << std::endl;
    std::future<int> future = std::async(std::launch::async, [] {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return 42;
    });
    std::cout << "future " << future.get() << std::endl;
    files();
    std::smatch match;
    std::string text = "id=17";
    std::cout << "regex " << std::regex_match(text, match, std::regex("id=(\\d+)")) << " " << match[1] << std::endl;
}
