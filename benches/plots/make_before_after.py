"""Before/after figures for presenting the improvements (docs/performance.md §7).
The figures from make_figures.py show the state before; these show both. Data copied from the raw
results, sources named per figure. Run: python3 benches/plots/make_before_after.py
(needs matplotlib); writes docs/perf-figures/*-before-after.png."""
import os

from make_figures import AQUA, AXIS, BLUE, INK, INK2, MUTED, ORANGE, OUT, SURF, plt, save

BEFORE = "#b5b3ab"  # recessive gray: the old state is context, not a series to compare hues with


def signing():
    # C path p50, µs, 1 KiB, before and after in one session: perf-results/phase-3-7/README.md.
    # RustCrypto with the key parsed once (L0 p50): Ed25519 and ML-DSA from
    # 2026-11-19-macos-m4pro-mldsa-tail.txt, ECDSA from phase-3-7/baselines-after.txt (digest sign).
    rows = [("Ed25519", 32.6, 67.3, 33.6), ("ECDSA P-256", 68.9, 201, 70), ("ECDSA P-384", 170.8, 476, 174),
            ("ECDSA P-521", 128.8, 364, 139), ("ML-DSA-44", 143.8, 242, 153), ("ML-DSA-65", 262.4, 420, 270),
            ("ML-DSA-87", 287.1, 536, 300)]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    h = 0.34
    for i, (name, l0, before, after) in enumerate(reversed(rows)):
        ax.barh(i + h / 2 + 0.02, before / l0, height=h, color=BEFORE)
        ax.barh(i - h / 2 - 0.02, after / l0, height=h, color=BLUE)
        ax.text(before / l0 + 0.04, i + h / 2 + 0.02, f"{before / l0:.1f}×  ({before:.0f} µs)", va="center",
                color=MUTED, fontsize=9.5)
        ax.text(after / l0 + 0.04, i - h / 2 - 0.02, f"{after / l0:.2f}×  ({after:.0f} µs)", va="center",
                color=INK2, fontsize=9.5)
    ax.axvline(1, color=INK2, lw=1)
    ax.text(1.02, len(rows) - 0.45, "RustCrypto = 1×", color=INK2, fontsize=9.5, va="bottom")
    ax.set_yticks(range(len(rows)), [r[0] for r in reversed(rows)])
    ax.set_ylim(-0.6, len(rows) - 0.1)
    ax.set_xlim(0, 3.6)
    ax.set_xlabel("time per signature relative to RustCrypto with the key parsed once (1 KiB message)")
    ax.grid(axis="y", visible=False)
    ax.set_title("Signing: from 1.6–2.9× RustCrypto to within 2–8 %")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=BEFORE, label="before: key parsed on every call"),
                       Patch(color=BLUE, label="after: parsed form kept per key version")],
              loc="upper left", bbox_to_anchor=(0, -0.14), ncol=2)
    fig.text(0.01, 0.01, "agc_sign from C, p50, macOS M4 Pro. ML-DSA medians vary between runs "
             "(random retry loop); its tail is in the next figure.", color=MUTED, fontsize=9)
    save(fig, "1-signing-before-after.png")


def threads():
    # AES-256-GCM 32 B decrypt, total ops/s, one context, one key per thread:
    # phase-3-7/c-threads-after.txt (shared RwLocks) and c-threads-read-mostly.txt (arc-swap snapshots).
    t = [1, 2, 4, 8, 12]
    before = [1.149, 2.205, 4.145, 2.652, 1.369]
    after = [1.187, 2.352, 4.695, 9.283, 11.967]
    after_shared = [1.193, 2.371, 4.640, 7.325, 9.474]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    ax.plot(t, [after[0] * n for n in t], color=AXIS, lw=1.5, label="ideal (1 thread × n)")
    for ys, c, lab in [(before, BEFORE, "before: shared lock counters"), (after, BLUE, "after: one key per thread"),
                       (after_shared, AQUA, "after: one key shared by all threads")]:
        ax.plot(t, ys, color=c, lw=2, marker="o", ms=7, mec=SURF, mew=2, label=lab)
    ax.text(12.25, after[-1], f"{after[-1]:.1f} M", va="center", color=INK2, fontsize=10)
    ax.text(12.25, after_shared[-1], f"{after_shared[-1]:.1f} M", va="center", color=INK2, fontsize=10)
    ax.text(12.25, before[-1], f"{before[-1]:.1f} M", va="center", color=MUTED, fontsize=10)
    ax.annotate("peak 4.1 M at 4 threads,\nthen falls", (4, before[2]), (5.1, 1.2), color=MUTED, fontsize=9.5,
                arrowprops=dict(arrowstyle="-", color=MUTED, lw=1))
    ax.set_xticks(t)
    ax.set_xlim(0.5, 13.3)
    ax.set_ylim(0, 14.5)
    ax.set_xlabel("threads on one context")
    ax.set_ylabel("decryptions per second, total (millions)")
    ax.set_title("Threads: decryption now scales with the cores (AES-256-GCM, 32 B)")
    fig.text(0.01, 0.01, "macOS M4 Pro, 8 performance + 4 efficiency cores. Encryption on macOS stays capped at "
             "~1.6 M/s by getentropy (F5, open); Linux has no such cap.", color=MUTED, fontsize=9)
    ax.legend(loc="upper left")
    save(fig, "4-threads-before-after.png")


def tail():
    # ML-DSA-65 sign 1 KiB, per-call percentiles, µs. RustCrypto and before (L2ffi):
    # 2026-11-19-macos-m4pro-mldsa-tail.txt; after: phase-3-7/c-latency-after.txt (agc_sign from C).
    q = ["p50", "p90", "p99", "p99.9"]
    l0 = [262, 673, 1370, 2023]
    before = [425, 837, 1443, 2038]
    after = [270, 679, 1424, 2004]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    x = list(range(len(q)))
    ax.plot(x, before, color=BEFORE, lw=2, marker="o", ms=7, mec=SURF, mew=2, label="agc_sign before")
    ax.plot(x, l0, color=BLUE, lw=2, marker="o", ms=7, mec=SURF, mew=2, label="RustCrypto, key parsed once")
    ax.plot(x, after, color=ORANGE, lw=2, marker="o", ms=7, mec=SURF, mew=2, label="agc_sign after", ls=(0, (4, 2)))
    ax.text(-0.08, before[0], f"before {before[0]} µs", va="center", ha="right", color=MUTED, fontsize=10)
    ax.text(-0.08, after[0], f"after {after[0]} µs\n(RustCrypto {l0[0]})", va="center", ha="right", color=INK2,
            fontsize=10)
    ax.text(3.08, 2020, "~2 ms for all three", va="center", color=INK2, fontsize=10)
    ax.set_xticks(x, q)
    ax.set_xlim(-0.75, 3.75)
    ax.legend(loc="upper left", bbox_to_anchor=(0.12, 1))
    ax.set_ylabel("µs per signature")
    ax.set_title("ML-DSA-65 signing: our median cost is gone; the ~2 ms tail is the algorithm's")
    fig.text(0.01, 0.01, "FIPS 204 signs in a retry loop with a random number of rounds; plain RustCrypto has the "
             "same tail. Budget real-time paths by the p99.9.", color=MUTED, fontsize=9)
    save(fig, "5-mldsa-tail-before-after.png")


def verify():
    # Verify 1 KiB, medians of 10 interleaved rounds, before and after in one session:
    # phase-3-7/baselines-before.txt and baselines-after.txt. Each ratio is against that file's own
    # L0 (RustCrypto with the public key parsed once); the label shows agc_verify's µs.
    rows = [("Ed25519", 34.9, 38.9, 35.2, 35.1), ("ECDSA P-256", 224.2, 221.6, 235.3, 233.5),
            ("ECDSA P-384", 631.1, 636.2, 627.9, 635.7), ("ECDSA P-521", 384.3, 407.1, 381.5, 407.5),
            ("ML-DSA-44", 27.5, 63.1, 27.5, 28.0), ("ML-DSA-65", 38.4, 102.8, 38.3, 38.8),
            ("ML-DSA-87", 55.1, 170.1, 55.3, 56.0)]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    h = 0.34
    for i, (name, l0b, before, l0a, after) in enumerate(reversed(rows)):
        rb, ra = before / l0b, after / l0a
        ax.barh(i + h / 2 + 0.02, rb, height=h, color=BEFORE)
        ax.barh(i - h / 2 - 0.02, ra, height=h, color=BLUE)
        ax.text(rb + 0.04, i + h / 2 + 0.02, f"{rb:.2f}×  ({before:.0f} µs)", va="center", color=MUTED, fontsize=9.5)
        ax.text(ra + 0.04, i - h / 2 - 0.02, f"{ra:.2f}×  ({after:.0f} µs)", va="center", color=INK2, fontsize=9.5)
    ax.axvline(1, color=INK2, lw=1)
    ax.text(1.02, len(rows) - 0.45, "RustCrypto = 1×", color=INK2, fontsize=9.5, va="bottom")
    ax.set_yticks(range(len(rows)), [r[0] for r in reversed(rows)])
    ax.set_ylim(-0.6, len(rows) - 0.1)
    ax.set_xlim(0, 3.6)
    ax.set_xlabel("time per verification relative to RustCrypto with the public key parsed once (1 KiB message)")
    ax.grid(axis="y", visible=False)
    ax.set_title("Verification: ML-DSA from 2.3–3.1× RustCrypto to within 2 %")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=BEFORE, label="before: public key decoded on every call"),
                       Patch(color=BLUE, label="after: decoded once per key version")],
              loc="upper left", bbox_to_anchor=(0, -0.14), ncol=2)
    fig.text(0.01, 0.01, "agc_verify, median, macOS M4 Pro. ECDSA decoded its public key cheaply already, so it "
             "barely changes; P-521 stays ~7 % over.", color=MUTED, fontsize=9)
    save(fig, "7-verify-before-after.png")


def encryption():
    # agc_encrypt / agc_decrypt from C, AES-256-GCM, p50 µs, median over 7 interleaved rounds of
    # before, after and RustCrypto alone in one session:
    # perf-results/2026-11-25-macos-m4pro-gcm-baseline/README.md.
    from matplotlib.patches import Patch
    from matplotlib.ticker import FixedLocator, NullLocator
    sizes = ["32 B", "1 KiB", "16 KiB", "1 MiB"]
    data = {"encrypt": ([0.79, 1.08, 6.04, 333.6], [2.96, 3.33, 8.42, 355.8], [1.58, 1.96, 6.67, 324.6]),
            "decrypt": ([0.08, 0.38, 5.25, 333.2], [2.04, 2.71, 11.58, 604.3], [0.58, 0.92, 5.62, 321.1])}

    def us(v):
        return f"{v:.0f} µs" if v >= 100 else f"{v:.2g} µs" if v < 1 else f"{v:.3g} µs"

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.6))
    h = 0.34
    for ax, (op, (l0, before, after)) in zip(axes, data.items()):
        for i in range(len(sizes)):
            y = len(sizes) - 1 - i
            for v, dy, c, ink in [(before[i], h / 2 + 0.02, BEFORE, MUTED), (after[i], -h / 2 - 0.02, BLUE, INK2)]:
                r = v / l0[i]
                # On a log axis a bar starts at 1× (RustCrypto) and spans the factor.
                ax.barh(y + dy, r - 1, left=1, height=h, color=c)
                ax.text(max(r, 1) * 1.08, y + dy, f"{r:.2g}×  ({us(v)})", va="center", color=ink, fontsize=9)
        ax.axvline(1, color=INK2, lw=1)
        ax.set_xscale("log")
        ax.set_xlim(0.85, 60)
        ax.xaxis.set_major_locator(FixedLocator([1, 2, 5, 10, 20]))
        ax.xaxis.set_minor_locator(NullLocator())
        ax.set_xticklabels(["1×", "2×", "5×", "10×", "20×"])
        ax.set_title(op, fontsize=12, loc="left", color=INK2)
        ax.grid(axis="y", visible=False)
        ax.set_yticks(range(len(sizes)), [f"{n}\nRustCrypto {us(t)}" for n, t in reversed(list(zip(sizes, l0)))],
                      fontsize=9.5)
        ax.set_ylim(-0.6, len(sizes) - 0.4)
    fig.supxlabel("time per call relative to RustCrypto alone (log scale)", color=INK2,
                  fontsize=11, y=0.1)
    fig.suptitle("AES-256-GCM: the fixed cost per call is now under 1 µs (was ~2–3); at 1 MiB we match RustCrypto",
                 x=0.01, ha="left", fontsize=14, color=INK)
    fig.legend(handles=[Patch(color=BEFORE, label="before"), Patch(color=BLUE, label="after")],
               loc="lower left", bbox_to_anchor=(0.06, 0.035), ncol=2)
    fig.text(0.01, 0.01, "agc_* from C, p50, macOS M4 Pro, one session. RustCrypto: key schedule once, fresh nonce, "
             "a new Vec per call (why 1 MiB reads < 1×: agc_* reuses the caller's buffer).", color=MUTED, fontsize=9)
    fig.tight_layout(rect=(0, 0.1, 1, 0.97), w_pad=3)
    fig.savefig(os.path.join(OUT, "2-encryption-before-after.png"), dpi=200)
    plt.close(fig)

if __name__ == "__main__":
    encryption()
    verify()
    signing()
    threads()
    tail()
