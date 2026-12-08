# AES-256-GCM: before, after and RustCrypto alone, in one session (2026-11-25, macOS arm64)

Apple M4 Pro, one session, 7 rounds. Each round runs the three variants one after the other,
with the start rotated per round, so drift in clock speed or thermal state affects all three alike.

- `before-N.txt`: the C path at tag `perf-baseline-before` (de34b0b, before any improvement),
  `target/c-bench/bench --quick --only latency`.
- `after-N.txt`: the same at `main` (435771d).
- `l0-N.txt`: RustCrypto alone (`benches/gcm_l0`): `Aes256Gcm` with the key schedule done once,
  a fresh nonce from `getrandom` per seal, `encrypt`/`decrypt` returning a new `Vec`. Same method
  as the C harness: each call timed on its own, 10 % warm-up, 0.25 s per measurement, p50.
- `progress.txt`: the order the runs took.
- Driver: `benches/gcm_l0/run.sh`.

## Results: p50 µs, median over the 7 rounds (min–max of the rounds)

| | RustCrypto | before | after |
|---|---|---|---|
| encrypt 32 B | 0.79 (0.79–0.79) | 2.96 (2.88–3.08) | 1.58 (1.50–1.58) |
| encrypt 1 KiB | 1.08 (1.08–1.21) | 3.33 (3.29–3.42) | 1.96 (1.88–1.96) |
| encrypt 16 KiB | 6.04 (5.58–6.04) | 8.42 (8.42–8.54) | 6.67 (6.62–6.71) |
| encrypt 1 MiB | 333.6 (330.5–335.2) | 355.8 (350.9–366.5) | 324.6 (319.9–325.3) |
| decrypt 32 B | 0.08 (0.08–0.08) | 2.04 (2.00–2.21) | 0.58 (0.54–0.58) |
| decrypt 1 KiB | 0.38 (0.38–0.42) | 2.71 (2.67–2.79) | 0.92 (0.92–0.92) |
| decrypt 16 KiB | 5.25 (5.21–5.25) | 11.58 (11.50–11.75) | 5.62 (5.58–5.62) |
| decrypt 1 MiB | 333.2 (329.1–333.7) | 604.3 (581.6–608.7) | 321.1 (316.1–323.6) |

- The C path now adds a fixed ~0.8 µs to encryption and ~0.5 µs to decryption (it was ~2.2 and
  ~2.0 µs, plus 0.26 ms/MiB for the plaintext wipe on decryption).
- At 1 MiB the C path is ~3 % faster than this baseline: RustCrypto's `encrypt`/`decrypt`
  return a new 1 MiB `Vec` per call (fresh pages), while `agc_*` writes into the caller's
  buffer, reused across calls. A native client using RustCrypto's in-place API would close
  that gap.
- RustCrypto's encryption includes one `getentropy` per seal for the nonce, as `agc_encrypt`
  does; that is why its 32 B encryption (0.79 µs) is ten times its decryption (0.08 µs).
