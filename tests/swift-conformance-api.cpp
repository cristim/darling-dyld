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
	auto ignore = [](const Hit&) { return Verdict::Valid; };
	auto only = [](uint32_t want) { return [want](uint32_t i) { return i == want; }; };
	// mode on answers, shadow and off never do
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, nullptr, type, inMapped, all, ignore) == c.mem + 0x3400);
	EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, nullptr, type, inMapped, all, ignore) == nullptr);
	EXPECT(answerProtocol(kSwiftTablesOff, t, proto, nullptr, type, inMapped, all, ignore) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, all, ignore) == c.mem + 0x3600);
	EXPECT(answerForeign(kSwiftTablesShadow, t, proto, "xyz", 3, inMapped, all, ignore) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOff, t, proto, "xyz", 3, inMapped, all, ignore) == nullptr);
	// the metadata table answers when the type probe finds nothing, with or without a type descriptor
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, nullptr, inMapped, all, ignore) == c.mem + 0x3500);
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, only(1), ignore) == c.mem + 0x3500);
	// the type table wins when both are loaded
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, all, ignore) == c.mem + 0x3400);
	// an image libobjc has not mapped answers nothing, in every table
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, none, ignore) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, none, ignore) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, only(2), ignore) == c.mem + 0x3600);
	// unknown keys answer nothing
	EXPECT(answerProtocol(kSwiftTablesOn, t, proto, nullptr, nullptr, inMapped, all, ignore) == nullptr);
	EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyw", 3, inMapped, all, ignore) == nullptr);
	// shadow validation of the descriptor a hit names (Metadata.h ProtocolConformanceDescriptor)
	{
		auto identity = [](uint64_t v) { return v; };
		auto yes = [](const void*) { return true; };
		auto anyClass = [](const char*, const void*) { return true; };
		ConformanceHead* d = (ConformanceHead*)(c.mem + 0x3400);
		uint64_t* protoCell = (uint64_t*)(c.mem + 0x3700);
		uint64_t* typeCell = (uint64_t*)(c.mem + 0x3708);
		auto relTo = [&](uint64_t from, uint64_t to) { return (int32_t)((int64_t)to - (int64_t)from); };
		const Hit typeHit = { d, Via::Type };
		const Hit metaHit = { d, Via::Metadata };
		auto check = [&](const Hit& h, const void* p, const void* k) { return validate(h, p, k, inMapped, identity, yes, anyClass); };
		d->protocol = relTo(0x3400, Cache::protoOff);
		d->typeRef = relTo(0x3404, Cache::typeOff);
		d->flags = 0;
		EXPECT(check(typeHit, proto, type) == Verdict::Valid);
		EXPECT(check(typeHit, type, type) == Verdict::Mismatch);               // the wrong protocol
		EXPECT(check(typeHit, proto, proto) == Verdict::Mismatch);             // the wrong type
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);              // a descriptor reference in the metadata table
		EXPECT(validate(typeHit, proto, type, inMapped, identity, [](const void*) { return false; }, anyClass) == Verdict::Mismatch);
		// an indirect protocol is read through its cell, as the cell is now
		*protoCell = Cache::protoOff + (uint64_t)c.mem;
		d->protocol = relTo(0x3400, 0x3700) | 1;
		EXPECT(check(typeHit, proto, type) == Verdict::Valid);
		*protoCell = (uint64_t)type;
		EXPECT(check(typeHit, proto, type) == Verdict::Mismatch);
		d->protocol = relTo(0x3400, Cache::protoOff);
		// an indirect type descriptor likewise; a signature is stripped before the compare
		d->flags = 1 << 3;
		d->typeRef = relTo(0x3404, 0x3708);
		*typeCell = (uint64_t)type | (0x1234ull << 48);
		EXPECT(check(typeHit, proto, type) == Verdict::Mismatch);
		EXPECT(validate(typeHit, proto, type, inMapped, [](uint64_t v) { return v & ((1ull << 48) - 1); }, yes, anyClass) == Verdict::Valid);
		*typeCell = (uint64_t)meta;
		EXPECT(validate(typeHit, proto, type, inMapped, identity, yes, anyClass) == Verdict::Mismatch);
		// a cell outside the mapped memory is a mismatch, not a fault
		d->typeRef = 0x40000000;
		EXPECT(check(typeHit, proto, type) == Verdict::Mismatch);
		// an indirect ObjC class, for the metadata table only
		d->flags = 3 << 3;
		d->typeRef = relTo(0x3404, 0x3708);
		*typeCell = (uint64_t)meta;
		EXPECT(check(metaHit, proto, meta) == Verdict::Valid);
		EXPECT(check(typeHit, proto, meta) == Verdict::Mismatch);
		// a class named by string is valid when the name resolves to the queried class, mismatch when it does not or is unreadable
		memcpy(c.mem + 0x3720, "NSFoo", 6);
		d->flags = 2 << 3;
		d->typeRef = relTo(0x3404, 0x3720);
		const char* seenName = nullptr;
		const void* seenClass = nullptr;
		auto recordClass = [&](const char* n, const void* k) { seenName = n; seenClass = k; return true; };
		EXPECT(validate(metaHit, proto, meta, inMapped, identity, yes, recordClass) == Verdict::Valid);
		EXPECT(seenName != nullptr && strcmp(seenName, "NSFoo") == 0 && seenClass == meta);
		EXPECT(validate(metaHit, proto, meta, inMapped, identity, yes, [](const char*, const void*) { return false; }) == Verdict::Mismatch);
		EXPECT(check(metaHit, type, meta) == Verdict::Mismatch);              // the protocol must still agree
		EXPECT(check(typeHit, proto, type) == Verdict::Mismatch);             // a type-table entry never names its type by string
		memset(c.mem + 0x3720, 'A', 0x600);                                  // no terminator within the bound
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);
		// a name that ends at the last mapped byte without a terminator must not be read past it
		memset(c.mem + 0x3FFB, 'A', 5);
		d->typeRef = relTo(0x3404, 0x3FFB);
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);
		d->typeRef = 0x40000000;                                              // name outside the mapped memory
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);
		// the metadata table holds ObjC classes only: a descriptor kind there, with a cell holding the class, is a mismatch
		d->flags = 1 << 3;
		d->typeRef = relTo(0x3404, 0x3708);
		*typeCell = (uint64_t)meta;
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);
		// kind 5 shares its low two bits with kind 1: a cell holding the queried type must not pass
		d->flags = 5 << 3;
		*typeCell = (uint64_t)type;
		EXPECT(check(typeHit, proto, type) == Verdict::Mismatch);
		d->flags = 7 << 3;
		*typeCell = (uint64_t)meta;
		EXPECT(check(metaHit, proto, meta) == Verdict::Mismatch);
		// the foreign identity is not compared; its kind must be a descriptor kind
		d->flags = 0;
		d->typeRef = relTo(0x3404, Cache::typeOff);
		EXPECT(check({ d, Via::Foreign }, proto, nullptr) == Verdict::Unverified);
		EXPECT(check({ d, Via::Foreign }, type, nullptr) == Verdict::Mismatch);
		d->flags = 2 << 3;
		EXPECT(check({ d, Via::Foreign }, proto, nullptr) == Verdict::Mismatch);
	}
	// the first loaded class of a duplicated name is the one it resolves to
	{
		int a, b, cc;
		FirstLoaded first;
		EXPECT(!first.visit(&a, false) && first.object == nullptr);
		EXPECT(first.visit(&b, true) && first.object == &b);
		EXPECT(first.visit(&cc, true) && first.object == &b);
		FirstLoaded none;
		EXPECT(!none.visit(&a, false) && !none.visit(&b, false) && none.object == nullptr);
	}
	// the shadow contract of the answer layer: the hit goes to the callback, nothing is answered, and off never calls it
	{
		unsigned calls = 0;
		Via seen = Via::Foreign;
		const void* seenConformance = nullptr;
		Verdict verdict = Verdict::Valid;
		auto onShadow = [&](const Hit& h) { ++calls; seen = h.via; seenConformance = h.conformance; return verdict; };
		EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, meta, type, inMapped, all, onShadow) == nullptr);
		EXPECT(calls == 1 && seen == Via::Type && seenConformance == c.mem + 0x3400);
		EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, meta, nullptr, inMapped, all, onShadow) == nullptr);
		EXPECT(calls == 2 && seen == Via::Metadata && seenConformance == c.mem + 0x3500);
		EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, nullptr, nullptr, inMapped, all, onShadow) == nullptr);
		EXPECT(calls == 3 && seenConformance == nullptr);
		EXPECT(answerForeign(kSwiftTablesShadow, t, proto, "xyz", 3, inMapped, all, onShadow) == nullptr);
		EXPECT(calls == 4 && seen == Via::Foreign && seenConformance == c.mem + 0x3600);
		EXPECT(answerProtocol(kSwiftTablesOff, t, proto, meta, type, inMapped, all, onShadow) == nullptr);
		EXPECT(answerForeign(kSwiftTablesOff, t, proto, "xyz", 3, inMapped, all, onShadow) == nullptr);
		EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, all, onShadow) == c.mem + 0x3400);
		EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, all, onShadow) == c.mem + 0x3600);
		EXPECT(calls == 6);
		// mode on answers only what the validator accepted: a rejected hit is not_found, whichever table it came from
		for ( Verdict v : { Verdict::Unverified, Verdict::Mismatch } ) {
			verdict = v;
			EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, type, inMapped, all, onShadow) == nullptr);
			EXPECT(answerProtocol(kSwiftTablesOn, t, proto, meta, nullptr, inMapped, all, onShadow) == nullptr);
			EXPECT(answerForeign(kSwiftTablesOn, t, proto, "xyz", 3, inMapped, all, onShadow) == nullptr);
		}
		EXPECT(calls == 12);
		// shadow still never answers, and an accepted miss is not an answer
		verdict = Verdict::Valid;
		EXPECT(answerProtocol(kSwiftTablesShadow, t, proto, meta, type, inMapped, all, onShadow) == nullptr);
		EXPECT(answerProtocol(kSwiftTablesOn, t, proto, nullptr, nullptr, inMapped, all, onShadow) == nullptr);
	}
	// the running counters print at powers of two and every 4096 lookups, and at no other count
	EXPECT(shadowReportDue(1) && shadowReportDue(2) && shadowReportDue(4) && shadowReportDue(2048) && shadowReportDue(4096) && shadowReportDue(8192));
	EXPECT(shadowReportDue(12288) && shadowReportDue(16384) && shadowReportDue(20480));
	EXPECT(!shadowReportDue(3) && !shadowReportDue(5) && !shadowReportDue(4095) && !shadowReportDue(4097) && !shadowReportDue(6000));
	{
		unsigned printed = 0;
		for ( uint64_t n = 1; n <= 20000; ++n )
			printed += shadowReportDue(n);
		EXPECT(printed == 16);   // 15 powers of two up to 16384, and 12288
	}
	// a zero-initialised verdict is not Valid
	EXPECT(Verdict() != Verdict::Valid && Verdict{} == Verdict::Mismatch);
	// the hit carries its table
	EXPECT(lookupProtocol(t, proto, meta, type, inMapped, all).via == Via::Type);
	EXPECT(lookupProtocol(t, proto, meta, nullptr, inMapped, all).via == Via::Metadata);
	printf(failures ? "FAILED\n" : "ok\n");
	return failures != 0;
}
