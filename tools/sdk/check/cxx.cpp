// The C++ runtime (libc++, libc++abi, libunwind from tools/build_cxx.py): exceptions,
// RTTI, thread_local, std::thread, iostream, containers. `run sdk-cxx-check`. Built by
// x86_64-prismos-c++.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <exception>
#include <functional>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <typeinfo>
#include <vector>

static int failed;

static void step(const char *what, bool ok, const std::string &detail = "")
{
	std::printf("sdk-cxx-check: %s %s%s%s\n", ok ? "ok  " : "FAIL", what, detail.empty() ? "" : ": ", detail.c_str());
	std::fflush(stdout);
	if (!ok) failed++;
}

// --- construction before main -----------------------------------------------------------

struct Registry {
	std::vector<std::string> names;
	Registry() { names.push_back("first"); }
};
static Registry registry;
static int after_registry = (registry.names.push_back("second"), 2);

// --- exceptions and RTTI ----------------------------------------------------------------

static std::atomic<int> destroyed{0};

struct Guard {
	~Guard() { destroyed++; }
};

struct Shape {
	virtual ~Shape() = default;
	virtual double area() const = 0;
};
struct Square : Shape {
	double side;
	explicit Square(double s) : side(s) {}
	double area() const override { return side * side; }
};
struct Circle : Shape {
	double radius;
	explicit Circle(double r) : radius(r) {}
	double area() const override { return 3.25 * radius * radius; }
};

struct Refused : std::runtime_error {
	int code;
	Refused(const std::string &what, int c) : std::runtime_error(what), code(c) {}
};

[[gnu::noinline]] static int deep(int n)
{
	Guard guard;
	if (n == 0) throw Refused("refused at the bottom", 42);
	return deep(n - 1) + 1;
}

static void exceptions()
{
	int code = 0;
	std::string what;
	destroyed = 0;
	try {
		deep(20);
	} catch (const std::exception &e) {
		what = e.what();
		if (auto *r = dynamic_cast<const Refused *>(&e)) code = r->code;
	}
	step("an exception through 21 frames: caught by its base class, the destructors on the way ran", code == 42 && what == "refused at the bottom" && destroyed == 21, what);

	bool rethrown = false, by_value = false;
	try {
		try {
			throw std::out_of_range("inner");
		} catch (...) {
			std::exception_ptr p = std::current_exception();
			rethrown = static_cast<bool>(p);
			std::rethrow_exception(p);
		}
	} catch (const std::logic_error &e) {
		by_value = std::string(e.what()) == "inner";
	}
	int number = 0;
	try {
		throw 7;
	} catch (int n) {
		number = n;
	}
	bool bad_alloc = false, bad_cast = false, at_range = false;
	try {
		std::vector<int> v(3);
		v.at(10) = 1;
	} catch (const std::out_of_range &) {
		at_range = true;
	}
	try {
		Square square(2);
		Shape &shape = square;
		(void)dynamic_cast<Circle &>(shape);
	} catch (const std::bad_cast &) {
		bad_cast = true;
	}
	try {
		throw std::bad_alloc();
	} catch (const std::exception &) {
		bad_alloc = true;
	}
	step("rethrow through exception_ptr, a thrown int, vector::at, bad_cast, bad_alloc", rethrown && by_value && number == 7 && at_range && bad_cast && bad_alloc);

	std::unique_ptr<Shape> shapes[] = {std::make_unique<Square>(2), std::make_unique<Circle>(2)};
	double total = 0;
	int squares = 0;
	for (auto &s : shapes) {
		total += s->area();
		squares += dynamic_cast<Square *>(s.get()) != nullptr;
	}
	const Shape &first = *shapes[0], &second = *shapes[1];
	std::string name = typeid(second).name();
	step("virtual calls, dynamic_cast and typeid", total == 17.0 && squares == 1 && typeid(first) == typeid(Square) && name.find("Circle") != std::string::npos, name);
}

// --- threads ----------------------------------------------------------------------------

static std::atomic<int> locals_destroyed{0};

struct Local {
	int value = 5;
	~Local() { locals_destroyed++; }
};
static thread_local Local local;
static thread_local int counter = 100;

static void threads()
{
	std::mutex m;
	std::condition_variable cv;
	long sum = 0;
	int ready = 0;
	bool go = false, separate = true;
	std::vector<std::thread> workers;
	for (int i = 0; i < 8; i++) {
		workers.emplace_back([&, i] {
			counter += i;
			local.value += i;
			{
				std::unique_lock<std::mutex> lock(m);
				ready++;
				cv.notify_all();
				cv.wait(lock, [&] { return go; });
			}
			for (int k = 0; k < 10000; k++) {
				std::lock_guard<std::mutex> lock(m);
				sum += k % 7;
			}
			std::lock_guard<std::mutex> lock(m);
			separate = separate && counter == 100 + i && local.value == 5 + i;
		});
	}
	{
		std::unique_lock<std::mutex> lock(m);
		cv.wait(lock, [&] { return ready == 8; });
		go = true;
		cv.notify_all();
	}
	for (auto &w : workers) w.join();
	long expect = 0;
	for (int k = 0; k < 10000; k++) expect += k % 7;
	step("8 std::threads on a mutex and a condition variable; thread_local values apart, their destructors ran", sum == 8 * expect && separate && counter == 100 && locals_destroyed == 8, std::to_string(sum));

	std::promise<int> promise;
	std::future<int> future = promise.get_future();
	std::thread failing([&] {
		try {
			throw std::domain_error("from the thread");
		} catch (...) {
			promise.set_exception(std::current_exception());
		}
	});
	std::string carried;
	try {
		(void)future.get();
	} catch (const std::domain_error &e) {
		carried = e.what();
	}
	failing.join();
	auto task = std::async(std::launch::async, [] { return 6 * 7; });
	std::once_flag once;
	int calls = 0;
	for (int i = 0; i < 3; i++) std::call_once(once, [&] { calls++; });
	auto before = std::chrono::steady_clock::now();
	std::this_thread::sleep_for(std::chrono::milliseconds(20));
	auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before).count();
	step("an exception carried out of a thread by a future; std::async, call_once, sleep_for", carried == "from the thread" && task.get() == 42 && calls == 1 && ms >= 19 && ms < 2000, std::to_string(ms) + " ms");
}

// --- the library ------------------------------------------------------------------------

static void library()
{
	std::ostringstream out;
	out << "pi is about " << 3.14159 << ", " << std::hex << 255 << std::dec << ", " << true << ' ' << std::string(3, 'x');
	std::istringstream in("12 abc 2.5");
	int n = 0;
	std::string word;
	double d = 0;
	in >> n >> word >> d;
	step("string streams: formatted output and input", out.str() == "pi is about 3.14159, ff, 1 xxx" && n == 12 && word == "abc" && d == 2.5, out.str());

	std::map<std::string, int> counts;
	std::vector<std::string> words = {"pear", "apple", "fig", "apple", "pear", "apple"};
	for (auto &w : words) counts[w]++;
	std::sort(words.begin(), words.end(), [](const std::string &a, const std::string &b) { return a.size() != b.size() ? a.size() < b.size() : a < b; });
	std::function<int(int)> twice = [](int x) { return 2 * x; };
	auto shared = std::make_shared<std::vector<int>>(1000, 3);
	std::weak_ptr<std::vector<int>> weak = shared;
	long total = 0;
	for (int v : *shared) total += v;
	shared.reset();
	step("map, vector, sort, std::function, shared_ptr and weak_ptr", counts["apple"] == 3 && counts.size() == 3 && words.front() == "fig" && words.back() == "apple" && twice(21) == 42 && total == 3000 && weak.expired());

	std::cout << "sdk-cxx-check: std::cout says " << 1.5 << " and " << std::string("hello") << std::endl;
	std::cerr << "";
	step("std::cout wrote a line", std::cout.good());
}

int main()
{
	step("objects with constructors were made before main, in order", registry.names.size() == 2 && registry.names[0] == "first" && after_registry == 2);
	exceptions();
	threads();
	library();
	// An exception nobody catches would end the program by SIGABRT; not tried here.
	std::puts(failed ? "sdk-cxx-check: FAILED" : "sdk-cxx-check: OK");
	return failed != 0;
}
