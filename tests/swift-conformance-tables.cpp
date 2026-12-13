// Host test of include/swift-conformance-tables.h against the real macOS 26 split cache (read-only) and a small synthetic
// cache. Driven by tests/swift-conformance-tables.rb. Exit 0 pass, 1 failure, 77 no cache here (local-only test).
// argv[1]: the directory holding dyld_shared_cache_arm64e and its sub-cache files.
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <vector>
#include <string>
#include "swift-conformance-tables.h"
#include "dyld_cache_format.h"
using namespace swift_conformance;
static int failures = 0;
#define EXPECT(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

struct Span {
	const uint8_t* base = nullptr;
	std::vector<std::pair<const uint8_t*, const uint8_t*>> regions;
	bool contains(const void* p, size_t n) const {
		const uint8_t* a = (const uint8_t*)p;
		for ( auto& r : regions ) {
			if ( a >= r.first && a <= r.second && n <= (size_t)(r.second - a) )
				return true;
		}
		return false;
	}
};
static bool readAt(int fd, void* buf, size_t n, off_t off) { return pread(fd, buf, n, off) == (ssize_t)n; }

// one PROT_NONE span of the whole cache, each file's mappings placed at (address - sharedRegionStart)
static bool mapCache(const std::string& dir, Span& span, uint64_t& swiftOptsOffset)
{
	std::string mainPath = dir + "/dyld_shared_cache_arm64e";
	int fd = open(mainPath.c_str(), O_RDONLY);
	if ( fd < 0 )
		return false;
	std::vector<uint8_t> hdr(0x1000);
	if ( !readAt(fd, hdr.data(), hdr.size(), 0) || memcmp(hdr.data(), "dyld_v1  arm64e", 15) != 0 ) {
		close(fd);
		return false;
	}
	const dyld_cache_header* h = (const dyld_cache_header*)hdr.data();
	uint64_t start = h->sharedRegionStart;
	swiftOptsOffset = h->swiftOptsOffset;
	std::vector<std::string> files = { mainPath };
	std::vector<dyld_subcache_entry> subs(h->subCacheArrayCount);
	if ( !readAt(fd, subs.data(), subs.size() * sizeof(dyld_subcache_entry), h->subCacheArrayOffset) ) {
		close(fd);
		return false;
	}
	for ( auto& s : subs )
		files.push_back(mainPath + std::string(s.fileSuffix, strnlen(s.fileSuffix, sizeof(s.fileSuffix))));
	close(fd);
	struct Piece { int fd; uint64_t at, size, fileOffset; };
	std::vector<Piece> pieces;
	std::vector<int> fds;
	auto fail = [&]() { for ( int f : fds ) close(f); return false; };
	uint64_t total = 0;
	for ( auto& f : files ) {
		int sfd = open(f.c_str(), O_RDONLY);
		if ( sfd >= 0 )
			fds.push_back(sfd);
		std::vector<uint8_t> sh(0x1000);
		if ( sfd < 0 || !readAt(sfd, sh.data(), sh.size(), 0) )
			return fail();
		const dyld_cache_header* sc = (const dyld_cache_header*)sh.data();
		std::vector<dyld_cache_mapping_info> maps(sc->mappingCount);
		if ( !readAt(sfd, maps.data(), maps.size() * sizeof(dyld_cache_mapping_info), sc->mappingOffset) )
			return fail();
		for ( auto& m : maps ) {
			pieces.push_back({ sfd, m.address - start, m.size, m.fileOffset });
			total = std::max(total, m.address - start + m.size);
		}
	}
	void* region = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if ( region == MAP_FAILED )
		return fail();
	span.base = (const uint8_t*)region;
	for ( auto& p : pieces ) {
		if ( mmap((uint8_t*)region + p.at, p.size, PROT_READ, MAP_PRIVATE | MAP_FIXED, p.fd, p.fileOffset) == MAP_FAILED ) {
			perror("mmap");
			return fail();
		}
		span.regions.push_back({ span.base + p.at, span.base + p.at + p.size });
	}
	fail(); // the mappings keep the files
	return true;
}

// the first entry of every occupied slot of a table
static std::vector<const Location*> occupiedEntries(const TableRef& ref)
{
	std::vector<const Location*> out;
	const HashTable* t = ref.table;
	const uint32_t* targets = (const uint32_t*)(t->tab + t->roundedTabSize + t->capacity);
	for ( uint32_t i = 0; i < t->capacity; ++i ) {
		if ( targets[i] != t->sentinelTarget )
			out.push_back((const Location*)((const uint8_t*)t + targets[i]));
	}
	return out;
}
enum Kind { kType, kMetadata, kForeign };

template<class InMapped, class IsLoaded>
static const void* lookup(Kind kind, const Tables& t, const Location& e, uint64_t protocolDelta, InMapped inMapped, IsLoaded isLoaded)
{
	const void* protocol = t.base + e.key2 + protocolDelta;
	switch ( kind ) {
		case kType:     return findType(t, protocol, t.base + e.key1, inMapped, isLoaded);
		case kMetadata: return findMetadata(t, protocol, t.base + e.key1, inMapped, isLoaded);
		case kForeign:  return findForeign(t, protocol, (const char*)t.base + (e.key1 & ((1ull << 48) - 1)), e.key1 >> 48, inMapped, isLoaded);
	}
	return nullptr;
}

static double nowSeconds() { timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec * 1e-9; }

static void realCache(const std::string& dir)
{
	Span span;
	uint64_t swiftOpts = 0;
	if ( !mapCache(dir, span, swiftOpts) ) {
		printf("cannot map the cache in %s\n", dir.c_str());
		exit(1);
	}
	auto inMapped = [&](const void* p, size_t n) { return span.contains(p, n); };
	auto allLoaded = [](uint32_t) { return true; };
	Tables t = decode(span.base, swiftOpts, inMapped);
	EXPECT(t.version == 3);
	EXPECT(t.type.table && t.metadata.table && t.foreign.table);
	if ( !(t.type.table && t.metadata.table && t.foreign.table) )
		return;
	printf("tables occupied: type %u metadata %u foreign %u\n", t.type.table->occupied, t.metadata.table->occupied, t.foreign.table->occupied);
	struct { Kind kind; const char* name; const TableRef* ref; } kinds[] = {
		{ kType, "type", &t.type }, { kMetadata, "metadata", &t.metadata }, { kForeign, "foreign", &t.foreign } };
	for ( auto& k : kinds ) {
		std::vector<const Location*> entries = occupiedEntries(*k.ref);
		EXPECT(entries.size() == k.ref->table->occupied);
		// (1) round trip of every 1000th entry by its own key; (2) a perturbed key misses; (3) a pointer outside the cache misses
		size_t checked = 0;
		for ( size_t i = 0; i < entries.size(); i += 1000, ++checked ) {
			const Location& e = *entries[i];
			const void* want = span.base + e.conformanceOffset();
			if ( lookup(k.kind, t, e, 0, inMapped, allLoaded) != want ) {
				printf("FAIL %s entry %zu does not round trip\n", k.name, i);
				++failures;
			}
			// the descriptor the entry names says the same: its protocol and type resolve to the entry's own key. The cells hold
			// slide-info v5 pointers on disk (34-bit runtime offset from the cache start), which dyld sees as slid addresses.
			{
				auto strip = [&](uint64_t v) { return (uint64_t)(uintptr_t)(span.base + (v & ((1ull << 34) - 1))); };
				auto anyClass = [](const char* name, const void*) { return name[0] != '\0'; };
				auto inLoadedImage = [](const void*) { return true; };
				const Via via = (k.kind == kType) ? Via::Type : (k.kind == kMetadata) ? Via::Metadata : Via::Foreign;
				const void* key = (k.kind == kForeign) ? nullptr : (const void*)(span.base + e.key1);
				const Verdict want_ = (k.kind == kForeign) ? Verdict::Unverified : Verdict::Valid;
				if ( validate(Hit{ want, via }, span.base + e.key2, key, inMapped, strip, inLoadedImage, anyClass) != want_ ) {
					printf("FAIL %s entry %zu: its descriptor does not name its own key and protocol\n", k.name, i);
					++failures;
				}
			}
			if ( lookup(k.kind, t, e, 8, inMapped, allLoaded) != nullptr ) {
				printf("FAIL %s entry %zu: a perturbed protocol still hits\n", k.name, i);
				++failures;
			}
			if ( k.kind != kForeign ) {
				const void* outside = (const uint8_t*)span.base - 0x1000;
				if ( findType(t, outside, outside, inMapped, allLoaded) != nullptr || findMetadata(t, outside, outside, inMapped, allLoaded) != nullptr ) {
					printf("FAIL %s: a pointer below the cache hits\n", k.name);
					++failures;
				}
			}
		}
		EXPECT(checked > 0);
	}
	// (4) duplicates: the first entry of a run whose next entry has another index. Unloaded first returns the second;
	// nothing loaded gives nullptr; a run that leaves the mapped region gives nullptr.
	std::vector<const Location*> typeEntries = occupiedEntries(t.type);
	const Location* dup = nullptr;
	for ( const Location* e : typeEntries ) {
		if ( e->nextIsDuplicate() && (e + 1)->dylibObjCIndex() != e->dylibObjCIndex() ) {
			dup = e;
			break;
		}
	}
	EXPECT(dup != nullptr);
	if ( dup != nullptr ) {
		uint32_t first = dup->dylibObjCIndex();
		const void* second = span.base + (dup + 1)->conformanceOffset();
		EXPECT(lookup(kType, t, *dup, 0, inMapped, [&](uint32_t i) { return i != first; }) == second);
		EXPECT(lookup(kType, t, *dup, 0, inMapped, [](uint32_t) { return false; }) == nullptr);
		auto cutAfterFirst = [&](const void* p, size_t n) {
			const uint8_t* a = (const uint8_t*)p;
			return span.contains(p, n) && !(a + n > (const uint8_t*)(dup + 1) && a < (const uint8_t*)(dup + 2));
		};
		EXPECT(lookup(kType, t, *dup, 0, cutAfterFirst, [&](uint32_t i) { return i != first; }) == nullptr);
	}
	// an objc loaded table: index >= count is not loaded
	// count 1, entsize 8, entry 0 loaded
	uint64_t rwt[2] = { 1ull | (8ull << 32), 1 };
	const objc_opt::objc_headeropt_rw_t* rw = (const objc_opt::objc_headeropt_rw_t*)rwt;
	const Location* e0 = typeEntries[0];
	auto fromRW = [&](uint32_t i) { return rw->isLoaded(i); };
	bool foundIdx0 = lookup(kType, t, *e0, 0, inMapped, fromRW) != nullptr;
	EXPECT(foundIdx0 == (e0->dylibObjCIndex() == 0));
	const Location* high = nullptr;
	for ( const Location* e : typeEntries ) {
		if ( !e->nextIsDuplicate() && e->dylibObjCIndex() >= 1 ) { high = e; break; }
	}
	EXPECT(high != nullptr && lookup(kType, t, *high, 0, inMapped, fromRW) == nullptr);
	// (5) the cost of a probe: 1M random lookups, hit and miss
	std::vector<Location> keys;
	for ( size_t i = 0; i < 1000; ++i )
		keys.push_back(*typeEntries[(i * 7919) % typeEntries.size()]);
	for ( int miss = 0; miss < 2; ++miss ) {
		size_t sink = 0;
		double a = nowSeconds();
		for ( size_t i = 0; i < 1000000; ++i )
			sink += lookup(kType, t, keys[(i * 2654435761u) % keys.size()], miss ? 8 : 0, inMapped, allLoaded) != nullptr;
		double ns = (nowSeconds() - a) * 1e9 / 1000000;
		printf("t_probe %s: %.0f ns per probe (%zu hits)\n", miss ? "miss" : "hit", ns, sink);
		EXPECT(miss ? sink == 0 : sink == 1000000);
	}
}

// A 8 KiB cache with one type table: shift 64, capacity 4, slot 2, a duplicate run A (index 0) then B (index 1).
struct Synthetic {
	alignas(4096) uint8_t mem[0x2000] = {};
	static constexpr uint64_t optsOff = 0x100, tableOff = 0x200, entryOff = 0x640, typeOff = 0x1000, protoOff = 0x1100;
	static constexpr uint64_t foreignOff = 0xa00, foreignEntryOff = 0xe40, nameOff = 0x1200;
	uint64_t aConformance = 0x800, bConformance = 0x900;
	Synthetic(uint32_t version, uint64_t metadataTableOffset, uint64_t aConformanceOffset = 0x800) {
		aConformance = aConformanceOffset;
		OptimizationHeader* oh = (OptimizationHeader*)(mem + optsOff);
		oh->version = version;
		oh->typeTableOffset = tableOff;
		oh->metadataTableOffset = metadataTableOffset;
		oh->foreignTableOffset = foreignOff;
		memcpy(mem + nameOff, "abc", 3);
		initTable(tableOff, entryOff, (uint8_t)(((typeOff & 7) << 5) | 16));
		Location* e = (Location*)(mem + entryOff);
		e[0] = { typeOff, protoOff, 1ull | (aConformance << 1) | (0ull << 48) };
		e[1] = { typeOff, protoOff, (bConformance << 1) | (1ull << 48) };
		initTable(foreignOff, foreignEntryOff, (uint8_t)((('a' & 7) << 5) | 3));
		*(Location*)(mem + foreignEntryOff) = { nameOff | (3ull << 48), protoOff, 0x800ull << 1 };
	}
	void initTable(uint64_t tableOffset, uint64_t firstEntry, uint8_t check) {
		HashTable* t = (HashTable*)(mem + tableOffset);
		t->capacity = 4; t->occupied = 1; t->shift = 64; t->mask = 0; t->roundedTabSize = 8; t->salt = 0x1234;
		t->sentinelTarget = ~0u;
		t->scramble[0] = 2;
		uint8_t* checkbytes = t->tab + 8;
		uint32_t* targets = (uint32_t*)(checkbytes + 4);
		for ( int i = 0; i < 4; ++i )
			targets[i] = ~0u;
		checkbytes[2] = check;
		targets[2] = (uint32_t)(firstEntry - tableOffset);
	}
	HashTable* typeTable() { return (HashTable*)(mem + tableOff); }
	uint32_t* typeTargets() { return (uint32_t*)(typeTable()->tab + 8 + 4); }
	bool inMapped(const void* p, size_t n) const { const uint8_t* a = (const uint8_t*)p; return a >= mem && a <= mem + sizeof(mem) && n <= (size_t)(mem + sizeof(mem) - a); }
};

static void synthetic()
{
	auto run = [](Synthetic& s, uint32_t versionWant, std::vector<uint32_t> loaded, const void* want, const char* what, uint64_t protoDelta = 0, uint64_t typeDelta = 0) {
		auto inMapped = [&](const void* p, size_t n) { return s.inMapped(p, n); };
		Tables t = decode(s.mem, Synthetic::optsOff, inMapped);
		EXPECT(t.version == versionWant);
		const void* got = findType(t, s.mem + Synthetic::protoOff + protoDelta, s.mem + Synthetic::typeOff + typeDelta, inMapped,
								   [&](uint32_t i) { for ( uint32_t l : loaded ) if ( l == i ) return true; return false; });
		if ( got != want ) {
			printf("FAIL synthetic %s: got %p want %p\n", what, got, want);
			++failures;
		}
	};
	Synthetic a(3, 0);
	// shift == 64 selects scramble[tab[..]] alone; A loaded, B loaded, only B loaded, none
	run(a, 3, { 0 }, a.mem + a.aConformance, "A loaded");
	run(a, 3, { 1 }, a.mem + a.bConformance, "run walks to B");
	run(a, 3, {}, nullptr, "nothing loaded");
	// shift 64 puts every key in slot 2 and the check byte only sees the low bits, so only the key comparison rejects these
	run(a, 3, { 0 }, nullptr, "another protocol in the same slot", 8, 0);
	run(a, 3, { 0 }, nullptr, "another type in the same slot", 0, 8);
	// the next table starts right after A: the run must stop there even though B is mapped
	Synthetic bounded(3, Synthetic::entryOff + sizeof(Location));
	run(bounded, 3, { 1 }, nullptr, "run stops at the table end");
	run(bounded, 3, { 0 }, bounded.mem + bounded.aConformance, "A before the table end");
	Synthetic v2(2, 0);
	run(v2, 2, { 0 }, nullptr, "version 2 reads nothing");
	Synthetic far(3, 0, 0x10000);
	run(far, 3, { 0 }, nullptr, "conformance outside the mapped region");
	// malformed tables: a miss, never a fault
	Synthetic scr(3, 0);
	scr.typeTable()->scramble[0] = 0x7fffffff;
	run(scr, 3, { 0 }, nullptr, "slot beyond the capacity");
	Synthetic msk(3, 0);
	msk.typeTable()->mask = 0x7fffffff;
	run(msk, 3, { 0 }, nullptr, "mask beyond the tab");
	Synthetic cap(3, 0);
	cap.typeTable()->capacity = 0x40000000;
	run(cap, 3, { 0 }, nullptr, "arrays beyond the mapped region");
	// check bytes mapped, targets array not: only counting the targets in the extent rejects it
	Synthetic ext(3, 0);
	{
		HashTable* tt = ext.typeTable();
		tt->capacity = 1500;
		uint8_t* checkbytes = tt->tab + 8;
		checkbytes[2] = (uint8_t)(((Synthetic::typeOff & 7) << 5) | 16);
		uint32_t* targets = (uint32_t*)(checkbytes + 1500);
		for ( int i = 0; i < 4; ++i )
			targets[i] = ~0u;
		targets[2] = (uint32_t)(Synthetic::entryOff - Synthetic::tableOff);
	}
	run(ext, 3, { 0 }, nullptr, "targets array beyond the mapped region");
	Synthetic hdr(3, 0);
	((OptimizationHeader*)(hdr.mem + Synthetic::optsOff))->typeTableOffset = 0x10000000;
	run(hdr, 3, { 0 }, nullptr, "table header beyond the mapped region");
	{
		Synthetic o(3, 0);
		auto inMapped = [&](const void* p, size_t n) { return o.inMapped(p, n); };
		Tables t = decode(o.mem, 0x10000000, inMapped);
		EXPECT(t.version == 0 && t.type.table == nullptr);
	}
	Synthetic past(3, Synthetic::entryOff + sizeof(Location));
	past.typeTargets()[2] = (uint32_t)(Synthetic::entryOff + sizeof(Location) - Synthetic::tableOff);
	run(past, 3, { 1 }, nullptr, "entry at the table end");
	Synthetic unm(3, 0);
	unm.typeTargets()[2] = 0x10000000;
	run(unm, 3, { 0 }, nullptr, "entry beyond the mapped region");
	// the foreign table: found by name content, a name outside the mapped region misses
	auto foreign = [](Synthetic& s, const std::string& name, const void* want, const char* what, uint64_t protoDelta = 0) {
		auto inMapped = [&](const void* p, size_t n) { return s.inMapped(p, n); };
		Tables t = decode(s.mem, Synthetic::optsOff, inMapped);
		const void* got = findForeign(t, s.mem + Synthetic::protoOff + protoDelta, name.data(), name.size(), inMapped, [](uint32_t) { return true; });
		if ( got != want ) {
			printf("FAIL synthetic foreign %s: got %p want %p\n", what, got, want);
			++failures;
		}
	};
	Synthetic f(3, 0);
	foreign(f, "abc", f.mem + 0x800, "by name");
	foreign(f, "abd", nullptr, "another name in the same slot");
	foreign(f, "abc", nullptr, "another protocol in the same slot", 8);
	// 35 bytes: the same check byte (35 & 0x1f == 3), the entry's 3 name bytes then zeros, so only the length differs
	foreign(f, std::string("abc") + std::string(32, '\0'), nullptr, "a longer name with the entry's name as prefix");
	Synthetic fu(3, 0);
	((uint32_t*)(((HashTable*)(fu.mem + Synthetic::foreignOff))->tab + 8 + 4))[2] = 0x10000000;
	foreign(fu, "abc", nullptr, "entry beyond the mapped region");
	Synthetic fo(3, 0);
	((Location*)(fo.mem + Synthetic::foreignEntryOff))->key1 = 0x10000ull | (3ull << 48);
	foreign(fo, "abc", nullptr, "entry name outside the mapped region");
}

int main(int argc, char** argv)
{
	synthetic();
	std::string dir = argc > 1 ? argv[1] : "";
	struct stat st;
	if ( dir.empty() || stat((dir + "/dyld_shared_cache_arm64e").c_str(), &st) != 0 ) {
		printf("synthetic cases done (%d failures); no cache at '%s': skipped the real-cache part\n", failures, dir.c_str());
		return failures ? 1 : 77;
	}
	realCache(dir);
	printf(failures ? "FAILED\n" : "ok\n");
	return failures ? 1 : 0;
}
