# Crash Dump Analysis

## Status and scope

This note documents the Chromium crash evidence examined for the **Broken Tab** investigation. It records the commands and selected output supplied during analysis, explains what those results support, and separates direct observations from interpretation. The cross-artifact incident findings are summarized in [Incident-Report.md](../Incident-Report.md).

The analyzed dump is `Chrome/Data/profile/Crashpad/reports/099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp`. The dump is a user minidump, so it contains registers, stack data, and only portions of process memory. Some object memory could not be read from this capture.

## Evidence reviewed

| Evidence | Observation | Use in this analysis |
|---|---|---|
| Crashpad minidump `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp` | WinDbg identifies an access violation and an exception context | Faulting instruction, registers, stack, and iterator object |
| Minidump exception listing (user screenshot) | Thread `0x1b08`, exception code `0xC0000005`, exception address `0x7ffd925eb8d8`, exception information `[1, 140727239295168]` | Independent view of exception metadata |
| Minidump module listing (user screenshot) | `chrome.dll` base `0x7ffd8dff0000`, size `0x102c1000`, end `0x7ffd9d2b1000` | Confirms the exception address is inside `chrome.dll` |
| WinDbg transcript pasted during analysis | Exception context, disassembly, stack frames, symbols, and locals | Primary source for the findings below |
| Chromium issue screenshot | CVE field displays `2026-2441` | Supports recording the challenge's CVE association; not an independent vulnerability assessment |

Copies of the supplied screenshots are preserved in [`Screenshots/`](../Screenshots/) and referenced below. They are supporting captures; the dump remains the primary technical evidence.

## Tool and symbol setup

The supplied WinDbg transcript records these commands:

```text
.sympath srv*C:\Symbols*https://chromium-browser-symsrv.commondatastorage.googleapis.com
.reload /f chrome.dll
```

The dump header reports Windows 10 x64, WinDbg AMD64, and a debug session time of **2026-10-23 13:04:07 UTC+03:00**. WinDbg reports `User Mini Dump File: Only registers, stack and portions of memory are available` and notes that exception context is available via `.ecxr`.

The transcript includes checksum warnings for `chrome.dll` and `ntdll.dll`, and some memory reads fail. Symbol names and source locations resolve for the relevant Chromium frames, but the dump's limited memory coverage constrains object inspection.

### Screenshot references

- Exception and module listing: [Crash-Dump-Exception-and-Modules.png](../Screenshots/Crash-Dump-Analysis/Crash-Dump-Exception-and-Modules.png)
- Thread listing: [Crash-Dump-Threads.png](../Screenshots/Crash-Dump-Analysis/Crash-Dump-Threads.png)
- Chromium issue page showing CVE field: [Chromium-CVE-Tracker.png](../Screenshots/Crash-Dump-Analysis/Chromium-CVE-Tracker.png)

## Analysis steps and outputs

### 1. Restore the exception context

Command:

```text
.ecxr
```

Selected output:

```text
rax=00007ffd9d1bc0c0 rbx=0000000000000002 rcx=0000000090af2db0
rdx=000057940024c100 rsi=00000033b7dfca90 rdi=00000033b7dfca80
rip=00007ffd925eb8d8 rsp=00000033b7dfc9d0 rbp=00000033b7dfcb70
```

**Interpretation:** `.ecxr` switches from the debugger's initial/default context to the register state saved at the exception. `RIP` is the instruction address; `RAX` contains the address the instruction was using.

### 2. Identify the instruction and attempted memory access

The transcript's exception-context disassembly is:

```text
chrome!std::__Cr::__cxx_atomic_fetch_add [inlined in chrome!blink::String::operator=+0x18]:
00007ffd`925eb8d8 f0ff00  lock inc dword ptr [rax]
                                      ds:00007ffd`9d1bc0c0=00000001
```

The accompanying `ln` lookup resolves the address to:

```text
(00007ffd`925eb8c0) chrome!blink::String::operator=+0x18
```

The minidump exception listing reports `EXCEPTION_ACCESS_VIOLATION`, exception address `0x7ffd925eb8d8`, and exception information `[1, 140727239295168]`. The first parameter (`1`) denotes a write access; the second is the target address. WinDbg shows that target in hexadecimal as `0x7ffd9d1bc0c0`.

**Interpretation:** The instruction is an atomic increment (`lock inc`) through `[rax]`. In the captured exception context, `RAX` is `0x7ffd9d1bc0c0`, so the write attempted to that address and raised the access violation. This is distinct from the instruction address in `RIP`.

### 3. Check the instruction against the loaded module

The module listing screenshot reports:

```text
chrome.dll  BaseAddress=0x7ffd8dff0000  Size=0x102c1000  EndAddress=0x7ffd9d2b1000
```

The instruction address falls within this range. Its relative virtual address is:

```text
0x7ffd925eb8d8 - 0x7ffd8dff0000 = 0x45fb8d8
```

**Interpretation:** The loaded-image range independently supports identifying `chrome.dll` as the image containing the faulting instruction. The absolute virtual address is specific to this process instance and its load layout.

### 4. Reconstruct the relevant call stack

Command:

```text
kv
```

Selected frames from the supplied output:

```text
06 ... chrome!blink::String::operator=+0x18
07 ... chrome!blink::FontFeatureValuesMapIterationSource::FetchNextItem+0x30
08 ... chrome!blink::bindings::PairSyncIterationSource<...>::Next+0x41
09 ... chrome!blink::`anonymous namespace'::v8_sync_iterator_css_font_feature_values_map::NextOperationCallback+0x7b
```

**Interpretation:** The stack connects the failing string assignment to `FontFeatureValuesMapIterationSource::FetchNextItem`, then to the pair-iterator operation and the generated V8 callback. This supports the execution path shown by the dump; it does not by itself establish the cause of the invalid pointer.

### 5. Recover the native iterator object's address

Commands:

```text
.frame /r 7
dv /t /v
```

Selected output:

```text
07 ... chrome!blink::FontFeatureValuesMapIterationSource::FetchNextItem+0x30
...
@rsi class blink::FontFeatureValuesMapIterationSource * this = 0x00002b34`0040ec50
<unavailable> class blink::ScriptState * script_state = <value unavailable>
<unavailable> class blink::String * map_key = <value unavailable>
@rdi class blink::Vector<unsigned int,0,blink::PartitionAllocator> * map_value = 0x00000033`b7dfca80 (empty)
```

**Interpretation:** In frame 7, `this` is explicitly typed as a pointer to `FontFeatureValuesMapIterationSource`; this is the native iterator object asked about in Task 9. The address, without WinDbg's digit separator, is `00002b340040ec50`.

The callback frame separately reports `blink_receiver = 0x00002b34`0040ec80` with type `blink::SyncIterator<CSSFontFeatureValuesMap>*`. That is a different object and should not be substituted for the `this` pointer in frame 7.

### 6. Supporting iterator dispatch context

The supplied transcript also contains:

```text
uf chrome!blink::bindings::SyncIteratorBase::next
```

and shows this dispatch sequence near the callback:

```text
mov rcx,rdi
mov rdx,rbx
mov r8,rax
call chrome!blink::bindings::SyncIteratorBase::next
```

This helps explain how the callback enters the native iterator path. It is supporting context; the Task 9 address above comes from the typed `this` value in frame 7, not from guessing among dispatch registers.

## Findings: Observation → Evidence → Analysis → Conclusion

### Finding 1 — Access violation in Chromium string assignment

- **Observation:** The renderer crashed while updating a string-related reference count.
- **Evidence:** Exception code `0xC0000005`; `RIP=0x7ffd925eb8d8`; instruction `lock inc dword ptr [rax]`; `RAX=0x7ffd9d1bc0c0`; symbol `chrome!blink::String::operator=+0x18`.
- **Analysis:** The instruction attempted a write through the pointer in `RAX`. The exception record marks the access as a write.
- **Conclusion:** The captured crash is a write access violation at `0x7ffd9d1bc0c0`, from an instruction at `0x7ffd925eb8d8` inside `chrome.dll`.

### Finding 2 — Iterator path reached from V8 callback

- **Observation:** The failing operation occurred while advancing a CSS font feature values map iterator.
- **Evidence:** `kv` frames 7–9 name `FontFeatureValuesMapIterationSource::FetchNextItem`, `PairSyncIterationSource<...>::Next`, and `v8_sync_iterator_css_font_feature_values_map::NextOperationCallback`.
- **Analysis:** The symbols and call stack establish the native-to-V8 iterator call path in this captured thread.
- **Conclusion:** The fault occurred during the `FetchNextItem` portion of the CSS font feature values map iteration path.

### Finding 3 — Native iterator object address

- **Observation:** WinDbg recovered the `this` pointer for `FetchNextItem`.
- **Evidence:** `.frame /r 7` followed by `dv /t /v` reports `FontFeatureValuesMapIterationSource * this = 0x00002b34`0040ec50`.
- **Analysis:** The type and function frame identify this as the native iteration-source object, while the callback's `blink_receiver` is a distinct wrapper object.
- **Conclusion:** The iterator object's address in this dump is `00002b340040ec50`.

## Limitations and confidence

- **High confidence:** Exception code, instruction address, attempted target address, symbolized faulting function, relevant stack frames, and frame-7 `this` value are directly present in the supplied WinDbg output.
- **Medium confidence:** The interpretation of the bug as a stale, corrupted, or otherwise invalid pointer is a hypothesis. The minidump shows the invalid access but does not establish how the pointer became invalid.
- **Not established by this artifact alone:** Initial compromise, exploitability, attacker intent, or the full relationship between this renderer crash and later downloads. Those require correlation with browser history, event logs, and network evidence.
- Google's Chrome stable release advisory identifies CVE-2026-2441 as a use-after-free in CSS and notes exploitation in the wild ([Google Chrome release](https://chromereleases.googleblog.com/2026/02/stable-channel-update-for-desktop_13.html)). The challenge screenshot and matching iterator function support associating this crash with that CVE; the minidump alone does not prove the bug's root cause.
- The exception address and object addresses are process-specific virtual addresses. Preserve the exact dump and debugger context when reproducing them.

## Reproduction command sequence

```text
.sympath srv*C:\Symbols*https://chromium-browser-symsrv.commondatastorage.googleapis.com
.reload /f chrome.dll
.ecxr
ln 00007ffd925eb8d8
kv
.frame /r 7
dv /t /v
```

## Evidence handling notes

- Keep the original evidence archive and dump unchanged; perform analysis on a working copy where possible.
- Record the dump filename, tool/version, symbol server, commands, and session time alongside future outputs.
- Do not publish the full evidence archive, credentials, payment details, or unrelated personal data.
- This note transcribes selected relevant output rather than treating a pasted terminal transcript as a complete chain-of-custody record.

## Related material

- Crash dump: `Chrome/Data/profile/Crashpad/reports/099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp`
- See the completed [browser](Browser-Forensics.md), [download](Downloads-Analysis.md), [network](Network-Forensics.md), and [malware](Malware-Analysis.md) reports for correlated evidence.







