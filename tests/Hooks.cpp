#include "REL/TEntryHook.h"
#include "REL/THook.h"
#include "REX/W32/KERNEL32.h"

namespace
{
	void Check(bool ok, std::source_location location = std::source_location::current())
	{
		if (!ok) {
			std::fprintf(stderr, "%s:%u: check failed\n", location.file_name(), location.line());
			std::exit(EXIT_FAILURE);
		}
	}

	int First() { return 1; }
	int Second() { return 2; }

	template <class Branch>
	void CheckIndirect()
	{
		const auto first = reinterpret_cast<std::uintptr_t>(First);
		const auto second = reinterpret_cast<std::uintptr_t>(Second);
		std::uintptr_t slot = first;
		Branch branch{ 0 };
		const auto address = reinterpret_cast<std::uintptr_t>(&branch);
		branch = Branch{ address, reinterpret_cast<std::uintptr_t>(&slot) };
		Check(Branch::TARGET(address) == reinterpret_cast<std::uintptr_t>(&slot));
		Check(Branch::DESTINATION(address) == first);

		const REL::Offset offset{ address - REX::FModule::GetExecutingModule().GetBaseAddress() };
		REL::THook hook{ offset, 0, Second };
		Check(hook() == 1);

		alignas(std::uintptr_t) std::array<std::byte, sizeof(slot)> storage;
		REL::Trampoline trampoline;
		trampoline.set_trampoline(storage.data(), storage.size());
		if constexpr (std::same_as<Branch, REL::ASM::CALL6>) {
			Check(trampoline.write_call<6>(address, second) == first);
		} else {
			Check(trampoline.write_jmp<6>(address, second) == first);
		}
		Check(Branch::DESTINATION(address) == second);
		Check(hook() == 1);
	}

	// Four small executable functions. The last has a seven-byte displaced span.
	constexpr REL::Version kRuntime{ 1, 2, 3 };
	constexpr REL::EntryPoint<int(), 5> kFirst{ REL::ID{ 1 }, kRuntime, { 0xB8, 1, 0, 0, 0 } };
	constexpr REL::EntryPoint<int(), 5> kSecond{ REL::ID{ 2 }, kRuntime, { 0xB8, 2, 0, 0, 0 } };
	constexpr REL::EntryPoint<int(), 5> kThird{ REL::ID{ 3 }, kRuntime, { 0xB8, 3, 0, 0, 0 } };
	constexpr REL::EntryPoint<int(), 7> kFourth{ REL::ID{ 4 }, kRuntime, { 0x90, 0x90, 0xB8, 4, 0, 0, 0 } };
	static_assert(!std::is_constructible_v<REL::TEntryHook<int(), 5>, decltype(kFirst), void (*)()>);

	std::uintptr_t g_base;

	std::uintptr_t Resolve(REL::ID id) { return g_base + id.id() * 32; }

	int Invoke(REL::ID id) { return reinterpret_cast<int (*)()>(Resolve(id))(); }

	void ResetCode(REL::Trampoline& trampoline, std::size_t capacity)
	{
		const auto emit = [](const auto& site) {
			REL::WriteData(Resolve(site.id), site.displaced);
			REL::WriteData(Resolve(site.id) + site.displaced.size(), std::uint8_t{ 0xC3 });
		};
		emit(kFirst);
		emit(kSecond);
		emit(kThird);
		emit(kFourth);
		Check(REX::W32::FlushInstructionCache(REX::W32::GetCurrentProcess(), reinterpret_cast<void*>(g_base), 256));
		trampoline.set_trampoline(reinterpret_cast<void*>(g_base + 256), capacity);
	}

	template <int Digit>
	struct Append
	{
		static int Modified() { return Original() * 10 + Digit; }
		inline static REL::TEntryHook Original{ kFirst, Modified };
	};

	template <int A, int B>
	void CheckChain()
	{
		REL::Trampoline trampoline;
		ResetCode(trampoline, 33 + 14);
		const REL::detail::EntryInstaller installer{ trampoline, kRuntime, Resolve };
		Check(installer.Install(Append<A>::Original).has_value());
		Check(Invoke(kFirst.id) == 10 + A);
		Check(!installer.Install(Append<A>::Original));
		REL::TEntryHook duplicate{ kFirst, Append<A>::Modified };
		Check(!installer.Install(duplicate));
		Check(installer.Install(Append<B>::Original).has_value());
		Check(Invoke(kFirst.id) == 100 + A * 10 + B);
		Check(trampoline.free_size() == 0);
	}

	void CheckIndirectEntries()
	{
		REL::Trampoline trampoline;
		ResetCode(trampoline, 28);
		const REL::detail::EntryInstaller installer{ trampoline, kRuntime, Resolve };
		REL::TEntryHook first{ kFirst, First };
		REL::TEntryHook second{ kSecond, Second };
		const auto slot = g_base + 208;
		REL::WriteData(Resolve(kFirst.id), REL::ASM::JMP6{ Resolve(kFirst.id), slot });
		REL::WriteData(slot, std::uintptr_t{ 0 });
		Check(!installer.Install(first));
		REL::WriteData(slot, Resolve(kFirst.id));
		Check(!installer.Install(first));
		REL::WriteData(slot, reinterpret_cast<std::uintptr_t>(Second));
		REL::WriteData(Resolve(kSecond.id), REL::ASM::JMP14{ reinterpret_cast<std::uintptr_t>(First) });
		Check(installer.Install(first, second).has_value());
		Check(first() == 2 && second() == 1);
		Check(Invoke(kFirst.id) == 1 && Invoke(kSecond.id) == 2);
	}

	void CheckGroup()
	{
		REL::Trampoline trampoline;
		ResetCode(trampoline, 133);
		REL::TEntryHook first{ kFirst, Second };
		REL::TEntryHook second{ kSecond, First };
		REL::TEntryHook third{ kThird, Second };
		REL::TEntryHook fourth{ kFourth, First };
		REL::detail::EntryInstaller installer{ trampoline, kRuntime, Resolve };
		const auto install = [&] { return installer.Install(first, second, third, fourth); };
		const auto unchanged = [&] {
			Check(trampoline.allocated_size() == 0);
			for (unsigned i = 1; i <= 4; ++i) {
				Check(Invoke(REL::ID{ i }) == static_cast<int>(i));
			}
		};
		Check(!install());
		unchanged();

		ResetCode(trampoline, 134);
		Check(!installer.Install(first, first));
		auto other = kFirst;
		other.runtime = REL::Version{ 2 };
		REL::TEntryHook unsupported{ other, First };
		Check(!installer.Install(unsupported));
		unchanged();

		const auto last = Resolve(kFourth.id) + 6;
		REL::WriteData(last, std::uint8_t{ 1 });
		const auto mismatch = install();
		Check(!mismatch && mismatch.error().site.id() == 4);
		REL::WriteData(last, std::uint8_t{ 0 });
		unchanged();

		// Fail after copying the last redirect, as can happen on protection restore.
		installer.write = [](std::uintptr_t dst, const void* src, std::size_t size) {
			Check(REL::WriteSafe(dst, src, size));
			return dst != Resolve(kFourth.id);
		};
		Check(!install());
		unchanged();
		installer.write = REL::WriteSafe;
		Check(install().has_value());
		Check(trampoline.free_size() == 0);
		Check(first() == 1 && second() == 2 && third() == 3 && fourth() == 4);
		Check(Invoke(kFirst.id) == 2 && Invoke(kSecond.id) == 1 && Invoke(kThird.id) == 2 && Invoke(kFourth.id) == 1);
	}
}

int main()
{
	CheckIndirect<REL::ASM::CALL6>();
	CheckIndirect<REL::ASM::JMP6>();
	using namespace REX::W32;
	auto* memory = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
	Check(memory != nullptr);
	g_base = reinterpret_cast<std::uintptr_t>(memory);
	CheckChain<2, 3>();
	CheckChain<5, 4>();
	CheckIndirectEntries();
	CheckGroup();
	Check(VirtualFree(memory, 0, MEM_RELEASE));
}
