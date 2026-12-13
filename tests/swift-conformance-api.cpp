// Host test of the answer layer in include/swift-conformance-tables.h (what dyld's two Swift lookups return per mode) on a
// small synthetic cache: one entry per table, each in slot 2 (shift 64). Driven by tests/swift-conformance-api.rb.
#include <stdio.h>
#include <string.h>
#include "swift-conformance-tables.h"

using namespace swift_conformance;
static int failures = 0;
#define EXPECT(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

struct Cache {
	alignas(4096) uint8_t mem[0x4000] = {};
	static constexpr uint64_t typeTable = 0x200, metaTable = 0x800, foreignTable = 0xe00, protoOff = 0x3000, typeOff = 0x3100, metaOff = 0x3200, nameOff = 0x3300;
	// a one-entry table: entry at table + 0x440, conformance at conformanceOff, loaded index idx
	void table(uint64_t at, uint64_t key1, uint8_t check, uint64_t conformanceOff, uint64_t idx) {
		HashTable* t = (HashTable*)(mem + at);
		t->capacity = 4; t->occupied = 1; t->shift = 64; t->mask = 0; t->roundedTabSize = 8; t->salt = 1; t->sentinelTarget = ~0u;
		t->scramble[0] = 2;
		uint8_t* checks = t->tab + 8;
		uint32_t* targets = (uint32_t*)(checks + 4);
		for ( int i = 0; i < 4; ++i )
			targets[i] = ~0u;
		checks[2] = check;
		targets[2] = 0x440;
		*(Location*)(mem + at + 0x440) = { key1, protoOff, (conformanceOff << 1) | (idx << 48) };
	}
	Cache() {
		OptimizationHeader* h = (OptimizationHeader*)(mem + 0x100);
		h->version = 3; h->typeTableOffset = typeTable; h->metadataTableOffset = metaTable; h->foreignTableOffset = foreignTable;
		table(typeTable, typeOff, (uint8_t)(((typeOff & 7) << 5) | 16), 0x3400, 0);
		table(metaTable, metaOff, (uint8_t)(((metaOff & 7) << 5) | 16), 0x3500, 1);
		memcpy(mem + nameOff, "xyz", 3);
		table(foreignTable, nameOff | (3ull << 48), (uint8_t)((('x' & 7) << 5) | 3), 0x3600, 2);
	}
	bool inMapped(const void* p, size_t n) const { const uint8_t* a = (const uint8_t*)p; return a >= mem && a <= mem + sizeof(mem) && n <= (size_t)(mem + sizeof(mem) - a); }
};

int main()
{
	Cache c;
	auto inMapped = [&](const void* p, size_t n) { return c.inMapped(p, n); };
	Tables t = decode(c.mem, 0x100, inMapped);
	EXPECT(t.version == 3 && t.type.table && t.metadata.table && t.foreign.table);
	const void* proto = c.mem + Cache::protoOff;
	const void* type = c.mem + Cache::typeOff;
	const void* meta = c.mem + Cache::metaOff;
	auto all = [](uint32_t) { return true; };
	auto none = [](uint32_t) { return false; };
	auto only = [](uint32_t want) { return [want](uint32_t i) { return i == want; }; };
	// mode on answers, shadow and off never do
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, nullptr, type, inMapped, all) == c.mem + 0x3400);
	EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, nullptr, type, inMapped, all) == nullptr);
	EXPECT(answerProtocol(kSwiftTablesOff, t, proto, nullptr, type, inMapped, all) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, all) == c.mem + 0x3600);
	EXPECT(answerForeign(kSwiftTablesShadow, t, proto, "xyz", 3, inMapped, all) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOff, t, proto, "xyz", 3, inMapped, all) == nullptr);
	// the metadata table answers when the type probe finds nothing, with or without a type descriptor
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, nullptr, inMapped, all) == c.mem + 0x3500);
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, only(1)) == c.mem + 0x3500);
	// the type table wins when both are loaded
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, all) == c.mem + 0x3400);
	// an image libobjc has not mapped answers nothing, in every table
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, none) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, none) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, only(2)) == c.mem + 0x3600);
	// unknown keys answer nothing
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, nullptr, nullptr, inMapped, all) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyw", 3, inMapped, all) == nullptr);
	printf(failures ? "FAILED\n" : "ok\n");
	return failures != 0;
}
