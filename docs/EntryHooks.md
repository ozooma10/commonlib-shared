# Function entry hooks

Use `REL::THook` for a call or jump site and `REL::THookVFT` for a vtable slot.
Use `REL::TEntryHook` when callers must be intercepted at a function entry.

```cpp
struct Update
{
    static void Modified(Actor* actor)
    {
        Original(actor);
    }

    inline static REL::TEntryHook Original{ Entry::Update, Modified };
};

auto result = REL::InstallEntryHooks(Update::Original, Draw::Original);
if (!result) {
    REX::ERROR("Entry {} failed ({})", result.error().site.id(), result.error().reason);
}
```

The game library supplies each `REL::EntryPoint<Signature, N>` with a required
Address Library ID, an exact runtime version and the first N bytes from the clean
executable. Verify the ABI and disassemble whole instructions covering at least
five bytes. The copied span must be position independent and have no incoming
branches to its interior. The installer does no instruction relocation.

Install during single-threaded startup after initializing the trampoline, while
no thread can execute or modify any of the entries. Construction is inert.
Each clean entry needs N + 28 bytes of nearby trampoline space. An existing
`E9` or `FF 25` jump, including an inline absolute jump, needs 14 bytes. The
original calls the destination observed at installation. The predecessor must
remain callable with the same ABI. Keep the hooks, code and trampoline alive
for the process lifetime. There is no unload or concurrent patching support.

An unrecognized entry rejects the group. Failed writes restore the original
entry bytes before returning an error. A failed restoration is fatal. Normal
Address Library lookup rules apply to required IDs.

Run `xmake test -P .` at the library root. The tests execute synthetic functions
on Windows x64 and need no game files.
