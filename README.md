# cfg-inject

Shellcode injection into a suspended child process through a pagefile-backed shared section and an APC on the child's initial thread, read statically and tested on Windows 11 Build 26300.

## Mechanism

Chains four behaviors, read statically and tested on Windows 11 Build 26300:

1. **PROC_THREAD_ATTRIBUTE_TRUSTED_APP** (attribute number 29, value 0x0002001D) -- a process-creation attribute that WinBase.h defines but Microsoft Learn does not describe. kernelbase reads only the first byte of its value; bits 8-31 are never read. With the value this tool passes (0x00000100) that byte is zero, so kernelbase passes nothing for the attribute and NtCreateUserProcess never receives it. The attribute enables nothing and is not needed; its only effect is that its presence makes CreateProcessInternalW skip a block of post-creation code.
2. **Pagefile-backed shared section** -- RW view mapped locally, written, unmapped, then RX view mapped into child. Strict W^X: no page is ever writable and executable at the same time.
3. **Cross-process CFG registration** -- SetProcessValidCallTargets marks offset 0 of the remote view as a valid Control Flow Guard call target. That offset is already valid, because the executable view of the section is a valid CFG target by default, so this registration is not needed. The call is best effort and its result is ignored.
4. **APC on initial suspended thread** -- queued APC fires before the entry point. No SetContextThread, no CreateRemoteThread.

## ETW-TI Profile

With no per-process logging enabled for the child, the chain produces two ETW-TI events, MapViewRemote and QueueApcThread. A consumer that enables thread suspend and resume logging for the child also receives RESUME_THREAD for the final resume.

| Event | Status |
|-------|--------|
| ALLOCVM_REMOTE | Not generated |
| WRITEVM_REMOTE | Not generated |
| PROTECTEXECVM | Not generated |
| SetContextThread | Not generated |
| MapViewRemote | Generated (unavoidable for this delivery) |
| QueueApcThread | Generated |
| RESUME_THREAD | Generated only where resume logging is enabled for the child |

The chain creates no remote thread, so the thread-creation sensors outside ETW-TI (thread-creation notify callbacks, Microsoft-Windows-Kernel-Process ThreadStart, Sysmon Event ID 8) have nothing to report. The two events the chain always produces, MapViewRemote and QueueApcThread, can be correlated: a view mapped into a newly created child and an APC whose routine address lies inside that view.

## Build

```
make all
```

Requires `x86_64-w64-mingw32-gcc` and `i686-w64-mingw32-gcc`.

## Usage

```
inline-execute cfg_inject.x64.o <target_exe> <shellcode>
```

Arguments:
- `z` -- target executable path (spawned as suspended child)
- `b` -- raw x64 shellcode (max 64 KB)

x64 only.

## OPSEC

- Indirect syscalls via `syscall;ret` gadget in ntdll (return address in MEM_IMAGE)
- Return-address spoofing (frame 0-1 within ntdll)
- PEB walk + DJB2 hash resolution (zero string residue, no NTDLL$ DFR symbols)
- Section MaximumProtection is PAGE_EXECUTE_READWRITE (observable through section-create logging or a handle snapshot, not an ETW-TI event; strict W^X enforced at the view level)
- CREATE_SUSPENDED is a known behavioral indicator

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
