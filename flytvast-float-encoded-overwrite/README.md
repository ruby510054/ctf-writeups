# flytvast — Overwriting a Return Address Through Float-Only Input

**Competition:** undutmaning CTF
**Category:** Pwn
**Techniques:** Unbounded array write, overwriting the loop counter to skip the canary, IEEE-754 bit-pattern encoding, ret2win

## Target

`main` reads lines with `fgets`, parses each with `strtod`, and stores it as a `float` on the stack until it gets an empty line. Then it prints every stored value. The prompts are in Swedish: it asks for your measurements to fit you a life vest (*flytväst*, a pun on float), then prints them back as "your vest". A `print_flag()` function at `0x4012b6` reads and prints the flag, but nothing ever calls it. Protections: canary and NX, no PIE.

## Vulnerability

Each value is stored at `rbp - 0x20 + counter * 4`, and `counter` just increments with no bounds check. Laid out by index:

| index | address | contents |
|---|---|---|
| 0–3 | `rbp-0x20 … rbp-0x14` | the float array |
| **4** | **`rbp-0x10`** | **`counter` itself** |
| 5 | `rbp-0x0c` | padding |
| 6–7 | `rbp-0x08` | canary |
| 8–9 | `rbp` | saved rbp |
| 10–11 | `rbp+0x08` | return address |

Writing past the array would normally run into the canary first. But the 5th value lands on `counter` itself, so it can set the index of the next write. Jumping straight to index 10 skips the canary and saved rbp, so the canary check still passes.

`offset_calc.py` derives these indices from addresses observed in GDB.

## Writing Exact Bits Through a Float

Every input goes through `strtod` (to a double) and then `cvtsd2ss` (to a float). To store a given 32-bit value, send the float whose bit pattern is that value:

```python
struct.unpack('<f', struct.pack('<I', bits))[0]
```

| bits wanted | string sent |
|---|---|
| `0x00000009` | `1.2611686178923354e-44` |
| `0x004012b6` | `5.884183973755553e-39` |
| `0x00000000` | `0.0` |

Both non-zero values are denormal floats (all exponent bits zero). Python's `repr` gives a string that parses back to exactly the same value, and both conversions keep it exact, so the bits arrive unchanged. This would be less reliable for a bit pattern that is a NaN (all exponent bits set), since converting a signaling NaN can change it. Small non-PIE code addresses like `0x4012b6` are never NaNs.

## Exploitation

| input | index written | effect |
|---|---|---|
| `1.1`, `2.2`, `3.3`, `4.4` | 0–3 | filler |
| bits `9` | 4 (`counter`) | `counter = 9`, then `counter++` makes it 10 |
| bits `0x4012b6` | 10 | return address, low half → `print_flag` |
| `0.0` | 11 | return address, high half → 0 |
| empty line | — | loop ends, the canary is intact, `main` returns into `print_flag` |

The value sent at index 4 is 9, not 10, because `counter` is incremented after every store.

The stack right before `main` returns, from one run:

![Stack before main returns](img/stack-before-ret.png)

Index 5 still holds leftover stack data and indices 6–9 were never written, so the canary is intact. `counter` ends at 12 after the writes to 10 and 11.

The print loop after the input loop runs up to `counter`, so it also prints the canary and saved rbp as floats. That's a free leak, but this exploit doesn't need it.

## Key Takeaways

A float-only interface doesn't limit which bits can be written; only the encoding changes. And a counter stored inside the range it indexes is part of the write primitive: overwriting it turned a linear overflow, which would hit the canary first, into a write that jumps over it.

---

Files in this folder:
- `exploit.py` — the exploit. It runs against the original remote by default, against `./flytvast` with `LOCAL`, or against `HOST=… PORT=…`.
- `img/stack-before-ret.png` — annotated GDB stack view from a run of the exploit.
- `offset_calc.py` — computes the index needed to reach the counter, canary, or either half of the return address from GDB-observed addresses.
