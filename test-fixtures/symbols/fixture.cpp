// Fixture for BangerGhidraMCP integration tests: a small program with rich symbols.
// Exercises namespaces, classes, virtual methods, overloads, a lambda, an anonymous
// namespace, global data, strings and a struct type. Build with build-msvc.bat (PE + PDB) or
// build-dwarf.sh (ELF + DWARF, GCC/Clang/zig).
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

namespace fixture {

struct Packet {
	unsigned int magic;
	unsigned short version;
	unsigned short flags;
	char name[16];
	int payload_length;
	unsigned char *payload;
};

enum class Color { Red = 1, Green = 2, Blue = 4 };

// Pointer first: 16 bytes with value at offset 8 on 64-bit, 8 bytes with value at 4 on 32-bit.
struct Node {
	Node *next;
	int value;
};

int g_counter = 0;
const char *g_banner = "BangerGhidraMCP fixture banner";

namespace {
NOINLINE int hidden_helper(int x) {
	return x * 3 + g_counter;
}
} // namespace

class Shape {
public:
	virtual ~Shape() = default;
	virtual double area() const = 0;
	virtual const char *kind() const { return "shape"; }
};

class Rectangle : public Shape {
public:
	Rectangle(double w, double h) : w_(w), h_(h) {}
	double area() const override { return w_ * h_; }
	const char *kind() const override { return "rectangle"; }

private:
	double w_, h_;
};

class Circle : public Shape {
public:
	explicit Circle(double r) : r_(r) {}
	double area() const override { return 3.14159 * r_ * r_; }
	const char *kind() const override { return "circle"; }

private:
	double r_;
};

NOINLINE int checksum(const Packet &p) {
	int sum = (int) p.magic ^ p.version ^ p.flags;
	for (int i = 0; i < p.payload_length; i++) {
#ifdef V2
		sum = ((sum << 3) | (sum >> 29)) + p.payload[i]; // v2: rotate-and-add
#else
		sum = (sum << 1) ^ p.payload[i];
#endif
	}
	return sum;
}

#ifdef V2
// v2: new function
NOINLINE bool validate_packet(const Packet &p) {
	if (p.version > 3) {
		std::puts("validate_packet: unsupported version");
		return false;
	}
	return p.payload_length >= 0 && p.payload_length < 4096;
}
#endif

NOINLINE int scale(int value) {
	return value * 2;
}

NOINLINE double scale(double value) {
	return value * 2.5;
}

NOINLINE int apply_twice(int seed) {
	auto twice = [](int v) { return hidden_helper(v) + 1; };
	return twice(twice(seed));
}

NOINLINE bool parse_packet(const unsigned char *data, int length, Packet *out) {
	if (length < 12) {
		std::puts("parse_packet: buffer too small");
		return false;
	}
	std::memcpy(&out->magic, data, 4);
	if (out->magic != 0x42414E47) {
		std::puts("parse_packet: bad magic");
		return false;
	}
#ifdef V2
	if (data[4] == 0xff) { // v2: reject reserved version
		std::puts("parse_packet: reserved version");
		return false;
	}
#endif
	out->version = (unsigned short) (data[4] | (data[5] << 8));
	out->flags = (unsigned short) (data[6] | (data[7] << 8));
	out->payload_length = length - 12;
	out->payload = const_cast<unsigned char *>(data + 12);
	std::strncpy(out->name, "packet", sizeof(out->name));
	g_counter++;
	return true;
}

#ifdef V2
#define pick_color choose_color // v2: same code, renamed
#endif
NOINLINE Color pick_color(int n) {
	switch (n % 3) {
		case 0:
			return Color::Red;
		case 1:
			return Color::Green;
		default:
			return Color::Blue;
	}
}

NOINLINE int sum_nodes(const Node *n) {
	if (n == nullptr) {
		std::puts("sum_nodes: empty list");
		return 0;
	}
	int sum = 0;
	for (; n != nullptr; n = n->next) {
		sum += n->value;
	}
	return sum;
}

} // namespace fixture

int main(int argc, char **argv) {
	using namespace fixture;
	std::puts(g_banner);

	unsigned char buf[32] = { 'G', 'N', 'A', 'B', 1, 0, 2, 0 };
	Packet p{};
	if (parse_packet(buf, argc + 20, &p)) {
#ifdef V2
		if (validate_packet(p))
#endif
		std::printf("checksum=%d\n", checksum(p));
	}

	Shape *shapes[2] = { new Rectangle(2.0, argc), new Circle(argc) };
	double total = 0;
	for (Shape *s : shapes) {
		std::printf("%s %f\n", s->kind(), s->area());
		total += s->area();
		delete s;
	}
	Node tail{nullptr, argc};
	Node head{&tail, 2};
	std::printf("%d %f %d %d %d\n", scale(argc), scale(total), apply_twice(argc),
		(int) pick_color(argc), sum_nodes(argc > 5 ? nullptr : &head));
	return 0;
}
