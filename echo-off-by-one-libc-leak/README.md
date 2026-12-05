# echo — Off-by-One Leak Chain Through a Full-RELRO/CET Binary

**Competition:** srdnlen CTF
**Category:** Pwn
**Techniques:** Off-by-one buffer overflow, progressive stack leaking, canary and libc leaks without a `pop rdi` gadget in the binary, ROP against a CET-marked (but not CET-enforced) binary

## Target

A tiny "echo" service: it reads into a 64-byte stack buffer one byte at a time, then `puts()`s it. Protections: Full RELRO, canary, NX, PIE, and an ELF marked for Intel CET (SHSTK + IBT). The marking alone enforces nothing: glibc 2.39 on Ubuntu 24.04 doesn't enable user-space shadow stacks by default.

## Vulnerability

`read_stdin(buf, limit)` keeps reading while `i <= limit`, so it reads `limit + 1` bytes. `limit` (`local_18` in Ghidra) sits right after the buffer at `buf[0x40]` and is reloaded every round, so the 65th byte sets how far the *next* round may write. Round by round, this walks the write window down the stack.

A read that stops because it's full writes no terminating `\0` (only a `\n` gets replaced by one), so `puts()` prints past the buffer. That makes the overflow a leak as well.

## Dead End: Fake RBP Into the GOT

The binary has no `pop rdi` gadget. The first idea was to overwrite the saved RBP with `puts@GOT + 0x50` and return to `lea rax, [rbp-0x50]; mov rdi, rax; call puts` inside `echo`, which leaks `puts`' libc address. That worked, but the next round's buffer (`rbp-0x50`) was then inside the GOT, which Full RELRO makes read-only, so the next `read` crashed. `debug_log.md` has the details and the variations tried (stack pivot, SROP, ret2dl-resolve, format string).

## Breakthrough: Leak Through `main`'s Frame

Pushing the window past `echo`'s return address reaches `main`'s own return address, `__libc_start_call_main+128`. Leaking it gives libc without touching the GOT, and the stack stays writable for the final payload.

**A note on CET:** the final chain works only because shadow stacks weren't enforced. SHSTK checks every `ret`, so the first `ret` into the chain would fault. IBT only checks indirect `call`/`jmp`, so it doesn't matter here.

## Exploitation Summary

Offsets from `buf` (`echo`'s `rbp - 0x50`):

```
[0x00:0x40] buf          [0x48] canary (low byte \x00)   [0x58] echo ret (main+0x59)
[0x40]      limit        [0x50] saved rbp                [0x78] __libc_start_call_main+128
```

The screenshots show the stack after each round of one run. They're cropped to `echo`'s frame plus the start of `main`'s, with a `buf+0xNN` column added. From `buf+0x60` on, the debugger's `rbp-…` labels are relative to `main`'s `rbp`.

### Round 1: raise the limit

The 65th byte sets `limit` to `0x48`. The padding after it is still `\x00`, so `puts` stops there.

![Round 1](img/round1-limit.png)

### Round 2: leak the canary

Write exactly `0x49` bytes: `limit = 0x77` for the next round, non-zero padding, and `\x01` over the canary's `\x00` low byte. `puts` then prints `canary[1:8]`. Round 4 writes the real canary back.

![Round 2](img/round2-canary.png)

### Round 3: leak libc

Write `0x78` non-zero bytes. `puts` runs on into `libc+0x2a1ca`. The exploit also checks that `puts`' `\n` comes right after the 6 leaked bytes: a `\x00` inside the leak would cut it short and still pass the low-12-bit check.

![Round 3](img/round3-libc.png)

### Round 4: ROP

`buf[0] = \x00` ends the loop, the real canary goes back, the saved rbp can be junk, and `ret` → `pop rdi` → `"/bin/sh"` → `system` fills `0x58..0x78` exactly. The first `ret` only aligns the stack for `system`.

![Round 4](img/round4-rop.png)

### Why there's no PIE or saved-rbp leak

The first version took 7 rounds and also leaked the saved rbp and the PIE base. The chain uses only libc gadgets and never returns to `main`, so neither is needed. Both are kept in `exploit.py` as commented-out code.

`exploit.py` retries whenever a leak contains `\x00` or the payload contains `\n`.
