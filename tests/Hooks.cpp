#include "REL/THook.h"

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
}

int main()
{
	CheckIndirect<REL::ASM::CALL6>();
	CheckIndirect<REL::ASM::JMP6>();
}
