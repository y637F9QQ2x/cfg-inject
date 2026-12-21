# cfg-inject

Shellcode injection via ComponentFilter-gated process creation with shared-section delivery and cross-process CFG target registration.

## Mechanism

Chains four behaviors discovered through original reverse engineering on Windows 11 Build 29728:

1. **PROC_THREAD_ATTRIBUTE_COMPONENT_FILTER** (0x0002001D) -- undocumented process-creation attribute. DWORD bitmask, bits 8-31 valid. Enables process creation from restricted contexts where plain CreateProcessW fails.
2. **Pagefile-backed shared section** -- RW view mapped locally, unmapped, then RX view mapped into child. Strict W^X.
3. **Cross-process CFG registration** -- SetProcessValidCallTargets on section-mapped memory registers the APC entry as a legitimate Control Flow Guard call target.
4. **APC on initial suspended thread** -- queued APC fires before the entry point. No SetContextThread, no CreateRemoteThread.

## ETW-TI Profile

| Event | Status |
|-------|--------|
| ALLOCVM_REMOTE | Not generated |
| WRITEVM_REMOTE | Not generated |
| PROTECTEXECVM | Not generated |
| SetContextThread | Not generated |
| THREAD_CREATE_REMOTE | Not generated |
| MapViewRemote | Generated (unavoidable) |
| QueueApcThread | Generated |

Net visible: MapViewRemote + QueueApcThread. Both low-priority in EDR correlation.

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
- Section MaximumProtection is PAGE_EXECUTE_READWRITE (telemetry signal, but strict W^X enforced)
- CREATE_SUSPENDED is a known behavioral indicator

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
