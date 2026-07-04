# 🔐 Time-Lock Capsule

A working implementation of an **RSA Time-Lock Puzzle** (Rivest, Shamir, Wagner — 1996):
encrypt a file so it can only be opened after a real amount of *forced sequential
computation* has been performed — not clock time, actual unavoidable work.

This is the same core idea behind modern **Verifiable Delay Functions (VDFs)**
used in Chia, Ethereum's randomness beacons, and sealed-bid auction systems.

## Why this is interesting (vs. a normal AES/RSA demo)

Normal encryption asks "who has the key?" This asks a different question:
**"how do I guarantee something can't be opened too *soon*, even by someone
with unlimited hardware — unless they're the one person who built the lock?"**

- Throwing more CPU cores or cloud servers at it **does not help** an attacker —
  the puzzle is inherently *sequential*, not parallelizable.
- The **creator** of the puzzle has a secret trapdoor (the RSA factorization)
  that lets them skip straight to the answer instantly.
- Everyone else must literally perform the squarings, one after another.

## The Math (short version)

1. Pick primes `p, q`. Let `n = p·q`, `φ(n) = (p-1)(q-1)`.
2. Puzzle: compute `b = a^(2^t) mod n` for random base `a`.
   - No known algorithm computes this faster than **t sequential squarings**
     unless you know `φ(n)`.
3. If you know `φ(n)` (the creator does):
   ```
   e = 2^t mod φ(n)      # Euler's theorem lets us shrink the exponent
   b = a^e mod n          # single fast modexp — done in milliseconds
   ```
4. The real secret (an AES-256 key) is masked as `K XOR SHA256(b)`.
   AES-256-GCM then encrypts your actual file using that key.

This is a genuine **hybrid cryptosystem**: the puzzle protects a symmetric key,
the fast symmetric cipher (AES-GCM) protects the bulk data — same pattern
used by TLS, PGP, and most real-world encryption.

## Project Structure

```
timelock_capsule/
├── timelock/
│   ├── puzzle.py         # RSA time-lock puzzle engine (the core idea)
│   ├── crypto_utils.py   # AES-256-GCM wrapper for the actual payload
│   └── cli.py            # Command-line interface
├── README.md
└── requirements.txt
```

## Setup

```bash
pip install pycryptodome
```

## Usage

**1. Encrypt a file, locked for N minutes:**
```bash
python -m timelock.cli encrypt secret.txt --minutes 5 -o secret.capsule
```
This writes two files:
- `secret.capsule` — safe to share/publish. Contains the puzzle + encrypted data.
- `secret.capsule.owner` — **keep this private**. Contains the RSA factorization
  that lets *you* unlock instantly. Never distribute this if you want the delay
  to be real, including for yourself later (e.g. a genuine "don't open until X" seal).

**2. Unlock the slow way (what everyone else has to do):**
```bash
python -m timelock.cli decrypt secret.capsule -o recovered.txt
```
Performs the actual `t` sequential squarings. No secret needed — just time.

**3. Unlock instantly (only works if you have the `.owner` file):**
```bash
python -m timelock.cli unlock secret.capsule -o recovered.txt
```

**4. Estimate solve time without solving it:**
```bash
python -m timelock.cli estimate secret.capsule
```

## Demo (verified working end-to-end)

```
$ python -m timelock.cli encrypt secret.txt --minutes 0.05 --bits 1024
[2/4] Calibrating this machine's squaring speed...
      ~277,156 sequential squarings/sec on this CPU core
[3/4] Target delay: 0.05 min  ->  t = 831,467 squarings

$ python -m timelock.cli unlock secret.capsule        # owner, instant
Unlocked instantly using owner trapdoor in 0.004574 seconds
(vs. 831,467 squarings the slow way).

$ python -m timelock.cli decrypt secret.capsule       # anyone else, slow
Solving time-lock puzzle the slow way: 831,467 sequential squarings...
Solved in 3.18 seconds.
```

Both paths recover **identical, correct plaintext** — the trapdoor is just
~650,000x faster because it sidesteps the sequential-work requirement entirely.

## Real-world applications of this idea

- **Sealed-bid auctions** — bids are "opened" automatically after a delay, no trusted auctioneer needed
- **Dead man's switches** — a will or disclosure that unlocks itself after a fixed delay if you don't intervene
- **Delayed key release** — key-escrow schemes where recovery is intentionally slow to deter casual snooping
- **Fair randomness beacons** — VDFs are the modern, GPU-resistant evolution of this exact idea

## Security Notes (be upfront about limits)

- This is an **educational implementation** of a real academic construction (RSW96),
  not an audited production library. Use vetted libraries (libsodium, OpenSSL) for
  anything security-critical.
- Squaring speed varies by CPU — the calibration step estimates delay for *this*
  machine; a different, faster machine solving the same puzzle later will finish
  proportionally faster (this is a known real limitation of RSW-style puzzles,
  and part of why VDFs were later developed to be more calibration-robust).
- 1024-bit RSA is used in the demo purely for fast squaring benchmarks; use
  `--bits 2048` for anything you actually care about.

## Suggested Extensions (great for a viva / interview talking points)

- Swap the RSA squaring puzzle for a **Wesolowski or Pietrzak VDF** and compare
  proof sizes and verification speed.
- Add a **verifiable delay proof** so a third party can confirm `t` was honestly
  set without solving the puzzle themselves.
- Build a small web UI where users can create a "future-unlock" capsule and
  watch a live progress bar as their browser solves it in JS via WebAssembly.
