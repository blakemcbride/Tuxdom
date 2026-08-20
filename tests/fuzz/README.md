# Fuzzing the NSS module

`IMPLEMENTATION-PLAN.md` ranks `libnss_tuxdom` as risk #1 — "highest
severity, highest likelihood" — and names a fuzz target as one of four
mitigations. The other three were built long ago; this is the fourth.

The module is `dlopen`'d into every process that resolves a user, including
setuid ones. A memory-safety defect here is a local privilege escalation inside
a library that root runs.

## Running it

```sh
make -C ../../client fuzz        # build
make -C ../../client fuzz-run    # corpus + 2M executions

# longer, and reproducible from its seed
../../client/build/nss-fuzz -n 320000000 -seed 20260813 -corpus corpus

# replay one case
../../client/build/nss-fuzz corpus/initgroups-limit-below-size
```

Both builds are sanitized (ASan + UBSan). That is not optional: the defect class
here is a write a few bytes past the caller's buffer, which does not crash, so a
fuzzer without a sanitizer would mostly prove the code does not segfault — the
weakest thing it could prove.

Where `clang` is installed the Makefile builds a **libFuzzer** target instead,
which is coverage-guided and strictly better. Without it, the same
`LLVMFuzzerTestOneInput` is driven by a standalone driver that replays the
corpus and then mutates.

## What is fuzzed, and what is not

The target is **buffer packing and `ERANGE` handling** — the part the plan
names, "where NSS modules classically corrupt memory". glibc calls these
functions with a caller-supplied buffer that may be too small, repeatedly,
growing it each time, so the interesting inputs are (reply, buffer size) pairs,
especially sizes that land in the middle of a string or a pointer array.

The socket protocol is fuzzed only as the vehicle for that. A malicious local
user cannot choose these bytes: `nss.sock` is answered by a root-owned process.
The threat model here is a buggy or compromised agent and ordinary corruption,
not an attacker. Robustness is still required — NSS must never corrupt its
caller — but this is not a target where a finding is automatically a
vulnerability.

`tux_call` is replaced at link time with `-Wl,--wrap=tux_call`, so the module
under test is compiled exactly as it ships: no test hooks, no `#ifdef`s, nothing
that could make the fuzzed code differ from the shipped code.

## What is checked

ASan catches writes outside the caller's buffer, and the buffer is `malloc`'d at
exactly the requested size so a one-byte overrun is a heap-buffer-overflow
rather than slack in a static array.

On top of that the harness asserts the contract glibc relies on, because a
module can violate it without crashing:

- on `NSS_STATUS_SUCCESS`, every returned pointer lies inside the caller's
  buffer and is NUL-terminated inside it — including each `gr_mem[i]` and the
  array's NULL terminator;
- on overflow, the status is `NSS_STATUS_TRYAGAIN` with `ERANGE`;
- `initgroups_dyn` never raises `*start` past `*size` or past `limit`.

A module that returned success while pointing at its own stack would pass a
crash-only fuzzer and destroy its caller.

## The corpus

`make-corpus.py` writes 27 hand-designed cases — buffer sizes that land exactly
at, one byte below, and far below what a reply needs; pointer arrays that fit
partly; member counts that disagree with the data; truncated and unterminated
replies; transport failures. They are committed so a regression is caught in the
first second of a run rather than somewhere in the next ten million executions,
and because they document what this target is for better than the code does.

Regenerate with `python3 make-corpus.py`.

## The documented run

```
./build/nss-fuzz -n 320000000 -seed 20260813 -corpus ../tests/fuzz/corpus
corpus: 27 case(s) replayed clean
ALL PASS (320000000 executions, no crash, no contract violation)
```

320 million executions, a little over an hour, at roughly 83,000/s. Zero
crashes, zero sanitizer reports, zero leaks — LeakSanitizer is on by default in
this build and was confirmed to fire on a deliberate leak, so that last claim is
a measurement rather than an absence of evidence.

Reproduce it with the seed above; the driver's PRNG is deterministic, so the
same seed replays the same 320 million inputs.

## What it found

**`initgroups_dyn` did not honour `limit`.** The check sat inside the
"caller's array is full" branch, where both paths broke anyway — so it was dead
code, and the limit was never enforced independently of the array size. A caller
asking for at most two groups and passing an array of eight got up to eight.

The module never wrote outside the array, so this was a contract violation
rather than memory corruption, and glibc passes either `-1` or `NGROUPS_MAX`
while the module caps replies at `TUX_MAX_GROUPS`, so nothing in the current
system reached it. It was fixed anyway: the module ABI is shared with every
other libc and every future caller, and the dead `break` is proof the
enforcement was intended and lost.

Fixed in `client/nss/nss_tuxdom.c`; regression case in
`tests/unit/nss-initgroups-test.c`, which fails against the old code.

## A note on writing fuzzers

Three harness defects came before that finding, and each one made the fuzzer
report millions of clean executions while testing almost nothing:

1. **The wire format is little-endian; the generator wrote big-endian.** Every
   count and every id came out byte-swapped, so a generated reply was rejected
   in its first four bytes and never reached the packer.
2. **The limit flag lived in the same byte as the entry-point selector.**
   `(rnd() % 7) | 0x80` is not `rnd() % 7` with a flag set — it changes the
   value mod 7, so enabling the flag silently called a different function.
3. **Reply shape and entry point were chosen independently**, so a well-formed
   group reply usually went to `getpwnam_r`, which rejects it immediately.

The lesson is the same one the rest of this project keeps learning: verify that
a test fails when the thing it tests is broken. Every check here was confirmed
against a deliberately reverted module, and the corpus alone catches the
regression in under a second.
