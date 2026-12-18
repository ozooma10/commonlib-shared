#include "REL/TEntryHook.h"

#include "REX/LOG.h"
#include "REX/W32/KERNEL32.h"

namespace REL::detail
{
	namespace
	{
		using namespace REX::W32;

		bool Accessible(std::uintptr_t address, std::size_t size, bool executable)
		{
			MEMORY_BASIC_INFORMATION region{};
			if (!VirtualQuery(reinterpret_cast<const void*>(address), &region, sizeof(region)) ||
				region.state != MEM_COMMIT || (region.protect & (PAGE_NOACCESS | PAGE_GUARD))) {
				return false;
			}
			const auto offset = address - reinterpret_cast<std::uintptr_t>(region.baseAddress);
			constexpr auto kExecute = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
			return size <= region.regionSize - offset && (!executable || (region.protect & kExecute));
		}

		bool Flush(std::uintptr_t address, std::size_t size)
		{
			return FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<const void*>(address), size);
		}
	}

	std::expected<void, EntryHookError> EntryInstaller::Apply(std::span<Patch> patches) const
	{
		std::size_t required = 0;
		for (auto& patch : patches) {
			if (patch.runtime != runtime) {
				return std::unexpected(EntryHookError{ patch.id, "unsupported runtime" });
			}
			if (patch.original || !patch.modified || !patch.id.id()) {
				return std::unexpected(EntryHookError{ patch.id, "invalid or already installed hook" });
			}

			const auto address = resolve(patch.id);
			patch.address = address;
			if (!Accessible(address, patch.displaced.size(), true) || address == patch.modified) {
				return std::unexpected(EntryHookError{ patch.id, "invalid entry point" });
			}
			for (const auto& prior : patches.first(&patch - patches.data())) {
				if (address < prior.address + prior.displaced.size() && prior.address < address + patch.displaced.size()) {
					return std::unexpected(EntryHookError{ patch.id, "overlapping entry points" });
				}
			}

			const auto* code = reinterpret_cast<const std::uint8_t*>(address);
			const bool direct = code[0] == 0xE9;
			const bool indirect = code[0] == 0xFF && code[1] == 0x25;
			if (direct) {
				patch.predecessor = ASM::JMP5::TARGET(address);
			} else if (indirect) {
				if (!Accessible(address, sizeof(ASM::JMP6), true) ||
					!Accessible(ASM::JMP6::TARGET(address), sizeof(std::uintptr_t), false)) {
					return std::unexpected(EntryHookError{ patch.id, "unreadable jump slot" });
				}
				patch.predecessor = ASM::JMP6::DESTINATION(address);
			} else if (std::ranges::equal(patch.displaced, std::span{ code, patch.displaced.size() })) {
				required += patch.displaced.size() + sizeof(ASM::JMP14);
			} else {
				return std::unexpected(EntryHookError{ patch.id, "unrecognized entry instructions" });
			}

			if (direct || indirect) {
				const auto target = patch.predecessor;
				if ((target >= address && target < address + sizeof(ASM::JMP5)) ||
					target == patch.modified || !Accessible(target, 1, true)) {
					return std::unexpected(EntryHookError{ patch.id, "invalid jump destination" });
				}
				// A second hook object can point back to its own callback through our relay.
				const ASM::JMP14 relay{ patch.modified };
				if (direct && Accessible(target, sizeof(relay), true) &&
					std::memcmp(reinterpret_cast<const void*>(target), &relay, sizeof(relay)) == 0) {
					return std::unexpected(EntryHookError{ patch.id, "hook already installed" });
				}
			}
			std::memcpy(&patch.saved, code, sizeof(patch.saved));
			required += sizeof(ASM::JMP14);
			if (required > trampoline.free_size()) {
				return std::unexpected(EntryHookError{ patch.id, "insufficient trampoline space" });
			}
		}

		// Stage in the unused tail. Only a committed group consumes trampoline space.
		const auto start = reinterpret_cast<std::uintptr_t>(trampoline.m_data + trampoline.m_size);
		auto cursor = start;
		for (auto& patch : patches) {
			if (!patch.predecessor) {
				patch.predecessor = cursor;
				REL::Write(cursor, patch.displaced.data(), patch.displaced.size());
				cursor += patch.displaced.size();
				REL::WriteData(cursor, ASM::JMP14{ patch.address + patch.displaced.size() });
				cursor += sizeof(ASM::JMP14);
			}
			const auto delta = static_cast<std::intptr_t>(cursor) - static_cast<std::intptr_t>(patch.address + sizeof(ASM::JMP5));
			if (!std::in_range<std::int32_t>(delta)) {
				return std::unexpected(EntryHookError{ patch.id, "trampoline out of range" });
			}
			patch.redirect = ASM::JMP5{ patch.address, cursor };
			REL::WriteData(cursor, ASM::JMP14{ patch.modified });
			cursor += sizeof(ASM::JMP14);
		}
		if (!Flush(start, required)) {
			return std::unexpected(EntryHookError{ patches.front().id, "trampoline cache flush failed" });
		}

		for (auto& patch : patches) {
			patch.original = patch.predecessor;
		}
		for (const auto& patch : patches) {
			if (write(patch.address, &patch.redirect, sizeof(patch.redirect)) && Flush(patch.address, sizeof(patch.redirect))) {
				continue;
			}

			// WriteSafe can report failure after copying. Include this entry in rollback.
			for (const auto& changed : patches.first(&patch - patches.data() + 1) | std::views::reverse) {
				const auto* code = reinterpret_cast<const void*>(changed.address);
				const auto size = sizeof(changed.saved);
				if (std::memcmp(code, &changed.saved, size) != 0 &&
					(!REL::WriteSafeData(changed.address, changed.saved) ||
						std::memcmp(code, &changed.saved, size) != 0 || !Flush(changed.address, size))) {
					REX::FAIL("Cannot restore function entry for ID {}", changed.id.id());
				}
			}
			for (auto& entry : patches) {
				entry.original = 0;
			}
			return std::unexpected(EntryHookError{ patch.id, "failed to publish entry hook" });
		}
		trampoline.m_size += required;
		return {};
	}
}
