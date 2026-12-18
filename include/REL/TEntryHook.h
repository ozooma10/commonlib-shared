#pragma once

#include "REL/ASM.h"
#include "REL/ID.h"
#include "REL/Trampoline.h"
#include "REL/Utility.h"

#include <expected>

namespace REL
{
	// Only whole, position-independent instructions verified for this runtime.
	template <class Signature, std::size_t N>
	struct EntryPoint
	{
		static_assert(std::is_function_v<Signature> && N >= sizeof(ASM::JMP5));
		ID                          id;
		Version                     runtime;
		std::array<std::uint8_t, N> displaced;
	};

	struct EntryHookError
	{
		ID               site;
		std::string_view reason;
	};

	template <class Signature, std::size_t N>
	class TEntryHook
	{
	public:
		constexpr TEntryHook(EntryPoint<Signature, N> site, Signature* modified) noexcept :
			m_site(site), m_modified(modified)
		{}

		TEntryHook(const TEntryHook&) = delete;
		TEntryHook& operator=(const TEntryHook&) = delete;

		template <class... Args>
		decltype(auto) operator()(Args&&... args) const
		{
			assert(m_original);
			return reinterpret_cast<Signature*>(m_original)(std::forward<Args>(args)...);
		}

	private:
		friend struct detail::EntryInstaller;

		EntryPoint<Signature, N> m_site;
		Signature*               m_modified;
		std::uintptr_t           m_original{};
	};

	namespace detail
	{
		struct EntryInstaller
		{
			Trampoline& trampoline;
			Version     runtime;
			std::uintptr_t (*resolve)(ID);
			bool (*write)(std::uintptr_t, const void*, std::size_t) = REL::WriteSafe;

			template <class... Hooks>
			std::expected<void, EntryHookError> Install(Hooks&... hooks) const
			{
				std::array patches{ Patch{ hooks.m_site.id, hooks.m_site.runtime, hooks.m_site.displaced,
					reinterpret_cast<std::uintptr_t>(hooks.m_modified), hooks.m_original }... };
				return Apply(patches);
			}

		private:
			struct Patch
			{
				ID                            id;
				Version                       runtime;
				std::span<const std::uint8_t> displaced;
				std::uintptr_t                modified;
				std::uintptr_t&               original;

				std::uintptr_t address{};
				std::uintptr_t predecessor{};
				ASM::JMP5      redirect{ 0 };
				ASM::JMP5      saved{ 0 };
			};

			std::expected<void, EntryHookError> Apply(std::span<Patch> patches) const;
		};
	}

	// Call once at a quiescent startup point after trampoline initialization.
	// The hooks and their trampoline must live for the rest of the process.
	template <class... Hooks>
	[[nodiscard]] std::expected<void, EntryHookError> InstallEntryHooks(Hooks&... hooks)
	{
		const auto runtime = REX::FModule::GetExecutingModule().GetFileVersion();
		return detail::EntryInstaller{ GetTrampoline(), runtime, [](ID id) { return id.address(); } }.Install(hooks...);
	}
}
