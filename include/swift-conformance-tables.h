// Reader for the Swift protocol-conformance tables of a dyld shared cache (version 3 of dyld-1378's SwiftOptimizationHeader,
// common/OptimizerSwift.h; probes as dyld-1378 DyldAPIs.cpp:2718-2849). A header so a host test can compile it without dyld.
// Every read of cache content goes through the caller's inMapped(ptr, size) predicate and a malformed read is a miss, never
// a fault; isLoaded(dylibObjCIndex) is the objc loaded bit (objc_headeropt_rw_t::isLoaded). Sibling of
// objc::StringHashTable::tryGetIndex (objc-shared-cache.h), which differs in the tab size field, the keys and the targets.
#ifndef SWIFT_CONFORMANCE_TABLES_H
#define SWIFT_CONFORMANCE_TABLES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "objc-shared-cache.h"
#include "swift-optimizations-version.h"

namespace swift_conformance {

struct OptimizationHeader {
	uint32_t version;
	uint32_t padding;
	uint64_t typeTableOffset;
	uint64_t metadataTableOffset;
	uint64_t foreignTableOffset;
	uint64_t prespecializationDataOffset;
	uint64_t prespecializedMetadataTableOffsets[8];
	static constexpr uint32_t supportedVersion = 3;
};
static_assert(sizeof(OptimizationHeader) == 0x68, "OptimizationHeader size");

// A table entry: the 16-byte key, then {nextIsDuplicate:1, conformanceCacheOffset:47, dylibObjCIndex:16}.
struct Location {
	uint64_t key1;
	uint64_t key2;
	uint64_t raw;
	bool nextIsDuplicate() const { return raw & 1; }
	uint64_t conformanceOffset() const { return (raw >> 1) & ((1ull << 47) - 1); }
	uint32_t dylibObjCIndex() const { return (uint32_t)(raw >> 48); }
};
static_assert(sizeof(Location) == 24, "Location size");

// Followed by tab[roundedTabSize], checkbytes[capacity], targets[capacity] (offsets from the table start; sentinelTarget = empty).
struct HashTable {
	uint32_t capacity, occupied, shift, mask, sentinelTarget, roundedTabSize;
	uint64_t salt;
	uint32_t scramble[256];
	uint8_t tab[0];
};

// One validated table; table == nullptr means "this table answers nothing".
struct TableRef {
	const HashTable* table = nullptr;
	const uint8_t*   end   = nullptr; // entries stop here (the next table, else the mapped region)
};

struct Tables {
	const uint8_t* base    = nullptr;
	uint32_t       version = 0;
	TableRef       type, metadata, foreign;
};

namespace detail {

// type and metadata keys are two offsets; their check byte carries this size (OptimizerSwift.cpp:224-229)
static constexpr size_t kTypeKeySize = 2 * sizeof(uint64_t);

inline uint64_t hashOf(const uint8_t* k, size_t n, uint64_t salt)
{
	return objc_opt::lookup8(const_cast<uint8_t*>(k), n, salt);
}

inline uint8_t checkbyte(uint8_t firstKeyByte, size_t keySize)
{
	return (uint8_t)(((firstKeyByte & 0x7) << 5) | (keySize & 0x1f));
}

template<class InMapped>
bool validateTable(const uint8_t* base, uint64_t offset, uint64_t end, InMapped inMapped, TableRef& out)
{
	if ( offset == 0 )
		return false;
	const HashTable* t = (const HashTable*)(base + offset);
	if ( !inMapped(t, sizeof(HashTable)) )
		return false;
	// the arrays after the header, in 64 bits so a hostile count cannot wrap
	uint64_t extent = sizeof(HashTable) + (uint64_t)t->roundedTabSize + (uint64_t)t->capacity * (1 + sizeof(uint32_t));
	if ( (uint64_t)t->mask >= t->roundedTabSize || !inMapped(t, extent) )
		return false;
	out.table = t;
	out.end   = base + end;
	return true;
}

// The index of the entry for (key1, protocolOffset) if the hash and the check byte say it may be in the table; the
// probe byte count and the first byte are those of the key the table was built with.
inline bool slot(const HashTable* t, const uint8_t* key1, size_t key1Size, uint64_t protocolOffset, uint8_t check, uint32_t& index)
{
	uint64_t val = hashOf(key1, key1Size, t->salt) ^ hashOf((const uint8_t*)&protocolOffset, sizeof(protocolOffset), t->salt);
	uint32_t h   = (uint32_t)((t->shift == 64) ? 0 : (val >> t->shift)) ^ t->scramble[t->tab[val & t->mask]];
	if ( h >= t->capacity )
		return false;
	const uint8_t* checkbytes = t->tab + t->roundedTabSize;
	if ( checkbytes[h] != check )
		return false;
	index = h;
	return true;
}

// Probe one table. keyMatches(entry) is the equality of the entry's key with the probe key. The first loaded entry of a
// duplicate run wins, as in dyld's lookups; the run stops at the table end.
template<class KeyMatches, class InMapped, class IsLoaded>
const void* probe(const Tables& tables, const TableRef& ref, const uint8_t* key1, size_t key1Size, uint64_t protocolOffset,
				  uint8_t check, KeyMatches keyMatches, InMapped inMapped, IsLoaded isLoaded)
{
	const HashTable* t = ref.table;
	uint32_t h;
	if ( t == nullptr || !slot(t, key1, key1Size, protocolOffset, check, h) )
		return nullptr;
	uint32_t target = ((const uint32_t*)(t->tab + t->roundedTabSize + t->capacity))[h];
	if ( target == t->sentinelTarget )
		return nullptr;
	const uint8_t* at = (const uint8_t*)t + target;
	if ( at + sizeof(Location) > ref.end || !inMapped(at, sizeof(Location)) )
		return nullptr;
	const Location* entry = (const Location*)at;
	if ( !keyMatches(*entry) )
		return nullptr;
	while ( true ) {
		if ( isLoaded(entry->dylibObjCIndex()) ) {
			const uint8_t* conformance = tables.base + entry->conformanceOffset();
			return inMapped(conformance, 1) ? conformance : nullptr;
		}
		if ( !entry->nextIsDuplicate() )
			return nullptr;
		const uint8_t* next = (const uint8_t*)(entry + 1);
		if ( next + sizeof(Location) > ref.end || !inMapped(next, sizeof(Location)) )
			return nullptr;
		entry = (const Location*)next;
	}
}

} // namespace detail

// Decode the tables of the cache mapped at base whose Swift header is at swiftOptsOffset. A header of another version
// leaves every table empty and reports the version it found.
template<class InMapped>
Tables decode(const uint8_t* base, uint64_t swiftOptsOffset, InMapped inMapped)
{
	Tables out;
	out.base = base;
	if ( swiftOptsOffset == 0 || !inMapped(base + swiftOptsOffset, sizeof(OptimizationHeader)) )
		return out;
	const OptimizationHeader* h = (const OptimizationHeader*)(base + swiftOptsOffset);
	out.version = h->version;
	if ( h->version != OptimizationHeader::supportedVersion )
		return out;
	const uint64_t offsets[3] = { h->typeTableOffset, h->metadataTableOffset, h->foreignTableOffset };
	TableRef* refs[3]         = { &out.type, &out.metadata, &out.foreign };
	for ( int i = 0; i < 3; ++i ) {
		// a table ends where the next one in the cache starts; the last one is bounded by the mapped region alone
		uint64_t end = UINT64_MAX >> 17;
		for ( int j = 0; j < 3; ++j ) {
			if ( offsets[j] > offsets[i] && offsets[j] < end )
				end = offsets[j];
		}
		detail::validateTable(base, offsets[i], end, inMapped, *refs[i]);
	}
	return out;
}

// _dyld_find_protocol_conformance's two table probes. A pointer outside the cache gives an offset no entry holds, so it
// misses without a region check. Returns the conformance descriptor, or nullptr.
template<class InMapped, class IsLoaded>
const void* findType(const Tables& t, const void* protocol, const void* typeDescriptor, InMapped inMapped, IsLoaded isLoaded)
{
	uint64_t type  = (uint64_t)typeDescriptor - (uint64_t)t.base;
	uint64_t proto = (uint64_t)protocol - (uint64_t)t.base;
	return detail::probe(t, t.type, (const uint8_t*)&type, sizeof(type), proto, detail::checkbyte((uint8_t)type, detail::kTypeKeySize),
						 [&](const Location& e) { return e.key1 == type && e.key2 == proto; }, inMapped, isLoaded);
}

template<class InMapped, class IsLoaded>
const void* findMetadata(const Tables& t, const void* protocol, const void* metadata, InMapped inMapped, IsLoaded isLoaded)
{
	uint64_t meta  = (uint64_t)metadata - (uint64_t)t.base;
	uint64_t proto = (uint64_t)protocol - (uint64_t)t.base;
	return detail::probe(t, t.metadata, (const uint8_t*)&meta, sizeof(meta), proto, detail::checkbyte((uint8_t)meta, detail::kTypeKeySize),
						 [&](const Location& e) { return e.key1 == meta && e.key2 == proto; }, inMapped, isLoaded);
}

// _dyld_find_foreign_type_protocol_conformance: the identity string is hashed and compared by content, against the string
// the entry names inside the cache (key1 = nameOffset:48 | nameLength:16).
template<class InMapped, class IsLoaded>
const void* findForeign(const Tables& t, const void* protocol, const char* name, size_t nameLength, InMapped inMapped, IsLoaded isLoaded)
{
	uint64_t proto = (uint64_t)protocol - (uint64_t)t.base;
	return detail::probe(t, t.foreign, (const uint8_t*)name, nameLength, proto, detail::checkbyte((uint8_t)name[0], nameLength),
						 [&](const Location& e) {
							 uint64_t entryNameOffset = e.key1 & ((1ull << 48) - 1);
							 uint64_t entryNameLength = e.key1 >> 48;
							 const uint8_t* entryName = t.base + entryNameOffset;
							 return e.key2 == proto && entryNameLength == nameLength && inMapped(entryName, nameLength)
								 && memcmp(entryName, name, nameLength) == 0;
						 }, inMapped, isLoaded);
}

// Valid is last, so a zero-initialised Verdict is a Mismatch and fails safe.
enum class Verdict { Mismatch, Unverified, Valid };

// Which table a would-hit came from.
enum class Via { Type, Metadata, Foreign };
struct Hit {
	const void* conformance = nullptr;
	Via         via         = Via::Type;
};

// The type table first, then the metadata table when the type probe found nothing loaded (dyld-1378 DyldAPIs.cpp:2736-2795).
// A NULL descriptor needs no skip: its offset is one no entry holds.
template<class InMapped, class IsLoaded>
Hit lookupProtocol(const Tables& t, const void* protocol, const void* metadata, const void* typeDescriptor, InMapped inMapped, IsLoaded isLoaded)
{
	Hit hit = { findType(t, protocol, typeDescriptor, inMapped, isLoaded), Via::Type };
	if ( hit.conformance == nullptr )
		hit = { findMetadata(t, protocol, metadata, inMapped, isLoaded), Via::Metadata };
	return hit;
}

// What dyld answers for _dyld_find_protocol_conformance. Only mode "on" answers, and only a hit that onHit accepts (onHit
// validates and counts it and returns its Verdict; only Valid is answered; an unvalidated or failed hit is not_found, so Swift
// scans). In "shadow" the would-hit goes to onHit and nothing is answered; in "off" nothing happens.
template<class InMapped, class IsLoaded, class OnHit>
const void* answerProtocol(SwiftTablesMode mode, const Tables& t, const void* protocol, const void* metadata, const void* typeDescriptor,
						   InMapped inMapped, IsLoaded isLoaded, OnHit onHit)
{
	if ( mode == kSwiftTablesOff )
		return nullptr;
	const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);
	const bool accepted = (onHit(hit) == Verdict::Valid);
	return (mode == kSwiftTablesOn && accepted) ? hit.conformance : nullptr;
}

template<class InMapped, class IsLoaded, class OnHit>
const void* answerForeign(SwiftTablesMode mode, const Tables& t, const void* protocol, const char* name, size_t nameLength,
						  InMapped inMapped, IsLoaded isLoaded, OnHit onHit)
{
	if ( mode == kSwiftTablesOff )
		return nullptr;
	const Hit hit = { findForeign(t, protocol, name, nameLength, inMapped, isLoaded), Via::Foreign };
	const bool accepted = (onHit(hit) == Verdict::Valid);
	return (mode == kSwiftTablesOn && accepted) ? hit.conformance : nullptr;
}

// The head of a ProtocolConformanceDescriptor (swift-6.2-RELEASE include/swift/ABI/Metadata.h:2857, MetadataRef.h:330): the
// protocol is a relative pointer whose low bit means "through a cell"; the type reference is a relative pointer to a
// descriptor, to a cell (indirect kinds) or to a class name; the flags carry the kind in bits 3-5.
struct ConformanceHead {
	int32_t  protocol;
	int32_t  typeRef;
	int32_t  witnessTablePattern;
	uint32_t flags;
};
static_assert(sizeof(ConformanceHead) == 16, "ConformanceHead size");

// Shadow mode prints its running counters at every power of two of the lookup count, then every 4096 lookups.
inline bool shadowReportDue(uint64_t lookups)
{
	return (lookups & (lookups - 1)) == 0 || (lookups % 4096) == 0;
}

namespace detail {
	enum { kMaxClassName = 512 };
	enum { kDirectTypeDescriptor = 0, kIndirectTypeDescriptor = 1, kDirectObjCClassName = 2, kIndirectObjCClass = 3 };

	// The target of a relative pointer field; when it names a cell, the cell's content now (the GOT override pass may have
	// rebound it since the cache was built), stripped of any signature. False when the cell is not readable.
	template<class InMapped, class Strip>
	bool resolve(const int32_t* field, bool lowBitMeansCell, bool isCell, InMapped inMapped, Strip strip, uint64_t& out)
	{
		const int32_t value = *field;
		isCell = isCell || (lowBitMeansCell && (value & 1));
		const uint8_t* target = (const uint8_t*)field + (int64_t)(lowBitMeansCell ? (value & ~1) : value);
		if ( !isCell ) {
			out = (uint64_t)(uintptr_t)target;
			return true;
		}
		if ( !inMapped(target, sizeof(uint64_t)) )
			return false;
		out = (uint64_t)strip(*(const uint64_t*)target);
		return true;
	}
}

// The class libobjc's name lookup returns among same-named classes: the first loaded one (feed it the enumeration in order).
struct FirstLoaded {
	const void* object = nullptr;
	// true once found, i.e. the enumeration can stop
	bool visit(const void* candidate, bool isLoaded) {
		if ( isLoaded && object == nullptr )
			object = candidate;
		return object != nullptr;
	}
};

// Checks the conformance a table entry named against the key it was found under: its protocol is the queried protocol, its
// type reference is the queried type descriptor (type table) or ObjC class (metadata table), and it lies in a loaded cache
// image (inLoadedCacheImage, dyld's own list, independent of the objc bit). The kind must be one the table can hold (type
// and foreign: descriptor, direct or through a cell; metadata: a class by name or through a cell). A class named by string
// is valid when classMatches(name, queried class) says the name resolves to it. The foreign table's identity is not
// compared (it carries import-info components): a foreign hit that passes the rest is Unverified.
template<class InMapped, class Strip, class InLoadedCacheImage, class ClassMatches>
Verdict validate(const Hit& hit, const void* protocol, const void* typeOrMetadata, InMapped inMapped, Strip strip,
				 InLoadedCacheImage inLoadedCacheImage, ClassMatches classMatches)
{
	if ( !inMapped(hit.conformance, sizeof(ConformanceHead)) || !inLoadedCacheImage(hit.conformance) )
		return Verdict::Mismatch;
	const ConformanceHead* d = (const ConformanceHead*)hit.conformance;
	uint64_t resolved;
	if ( !detail::resolve(&d->protocol, true, false, inMapped, strip, resolved) || resolved != (uint64_t)(uintptr_t)protocol )
		return Verdict::Mismatch;
	const unsigned kind = (d->flags >> 3) & 7;
	const bool descriptorKind = (kind == detail::kDirectTypeDescriptor) || (kind == detail::kIndirectTypeDescriptor);
	if ( hit.via == Via::Foreign )
		return descriptorKind ? Verdict::Unverified : Verdict::Mismatch;
	if ( hit.via == Via::Metadata && kind == detail::kDirectObjCClassName ) {
		if ( !detail::resolve(&d->typeRef, false, false, inMapped, strip, resolved) )
			return Verdict::Mismatch;
		const char* name = (const char*)(uintptr_t)resolved;
		size_t length = 0;
		while ( length < detail::kMaxClassName && inMapped(name + length, 1) && name[length] != '\0' )
			++length;
		if ( length == 0 || length == detail::kMaxClassName || !inMapped(name + length, 1) )
			return Verdict::Mismatch;
		return classMatches(name, typeOrMetadata) ? Verdict::Valid : Verdict::Mismatch;
	}
	const bool wantsKind = (hit.via == Via::Type) ? descriptorKind : (kind == detail::kIndirectObjCClass);
	if ( !wantsKind )
		return Verdict::Mismatch;
	const bool isCell = (kind == detail::kIndirectTypeDescriptor) || (kind == detail::kIndirectObjCClass);
	if ( !detail::resolve(&d->typeRef, false, isCell, inMapped, strip, resolved) || resolved != (uint64_t)(uintptr_t)typeOrMetadata )
		return Verdict::Mismatch;
	return Verdict::Valid;
}

} // namespace swift_conformance

#endif // SWIFT_CONFORMANCE_TABLES_H
