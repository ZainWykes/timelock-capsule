#!/usr/bin/env python3
"""
cli.py — Command-line interface for the Time-Lock Capsule.

USAGE
-----
Encrypt a file, locked for N minutes (attacker must brute-force):
    python -m timelock.cli encrypt secret.txt --minutes 2 -o secret.capsule

  This also writes secret.capsule.owner — KEEP THIS PRIVATE. It contains
  the RSA factorization (p, q) that lets only the creator unlock instantly.
  Do NOT distribute the .owner file if you want the delay to be real for
  everyone, including yourself.

Decrypt the slow way (anyone can do this — no secret needed, just time):
    python -m timelock.cli decrypt secret.capsule -o recovered.txt

Decrypt instantly (only works if you have the matching .owner file):
    python -m timelock.cli unlock secret.capsule -o recovered.txt

Estimate solve time without solving it:
    python -m timelock.cli estimate secret.capsule
"""

import argparse
import base64
import json
import sys
import time

from . import puzzle
from . import crypto_utils


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


def cmd_encrypt(args):
    with open(args.infile, "rb") as f:
        plaintext = f.read()

    print(f"[1/4] Generating {args.bits}-bit RSA modulus (this can take a few seconds)...")
    n, phi_n, p, q = puzzle.generate_modulus(bits=args.bits)

    print("[2/4] Calibrating this machine's squaring speed...")
    rate = puzzle.calibrate_squarings_per_second(n)
    print(f"      ~{rate:,.0f} sequential squarings/sec on this CPU core")

    t = puzzle.seconds_to_t(n, args.minutes * 60, squarings_per_sec=rate)
    print(f"[3/4] Target delay: {args.minutes} min  ->  t = {t:,} squarings")

    aes_key = crypto_utils.generate_aes_key()
    enc = crypto_utils.aes_encrypt(plaintext, aes_key)
    lock = puzzle.lock_bytes(aes_key, n, phi_n, t)

    capsule = {
        "version": 1,
        "n": str(lock["n"]),
        "a": str(lock["a"]),
        "t": lock["t"],
        "locked_key": _b64e(lock["locked"]),
        "nonce": _b64e(enc["nonce"]),
        "tag": _b64e(enc["tag"]),
        "ciphertext": _b64e(enc["ciphertext"]),
        "estimated_squarings_per_sec": rate,
    }
    owner_secret = {"p": str(p), "q": str(q), "n": str(n)}

    out_path = args.output or (args.infile + ".capsule")
    with open(out_path, "w") as f:
        json.dump(capsule, f, indent=2)
    owner_path = out_path + ".owner"
    with open(owner_path, "w") as f:
        json.dump(owner_secret, f, indent=2)

    print(f"[4/4] Wrote capsule:      {out_path}")
    print(f"       Wrote owner key:   {owner_path}  (KEEP PRIVATE, lets you unlock instantly)")
    print("\nAnyone with only the .capsule file must perform "
          f"{t:,} sequential squarings (~{args.minutes} min on this CPU) to open it.")


def cmd_decrypt(args):
    """Brute-force path: no secret needed, just raw sequential computation."""
    with open(args.infile) as f:
        capsule = json.load(f)

    n = int(capsule["n"])
    a = int(capsule["a"])
    t = capsule["t"]

    print(f"Solving time-lock puzzle the slow way: {t:,} sequential squarings...")
    start = time.perf_counter()
    b = puzzle.solve_puzzle_bruteforce(a, n, t, progress_every=max(1, t // 20))
    elapsed = time.perf_counter() - start
    print(f"Solved in {elapsed:.2f} seconds.")

    _finish_decrypt(capsule, b, args.output)


def cmd_unlock(args):
    """Trapdoor path: instant, requires the .owner file."""
    with open(args.infile) as f:
        capsule = json.load(f)
    owner_path = args.owner or (args.infile + ".owner")
    with open(owner_path) as f:
        owner = json.load(f)

    n = int(capsule["n"])
    a = int(capsule["a"])
    t = capsule["t"]
    p, q = int(owner["p"]), int(owner["q"])
    phi_n = (p - 1) * (q - 1)

    start = time.perf_counter()
    b = puzzle.solve_puzzle_trapdoor(a, n, phi_n, t)
    elapsed = time.perf_counter() - start
    print(f"Unlocked instantly using owner trapdoor in {elapsed:.6f} seconds "
          f"(vs. {t:,} squarings the slow way).")

    _finish_decrypt(capsule, b, args.output)


def _finish_decrypt(capsule, b, output):
    locked_key = _b64d(capsule["locked_key"])
    aes_key = puzzle.unlock_bytes(locked_key, b)
    plaintext = crypto_utils.aes_decrypt(
        _b64d(capsule["ciphertext"]), aes_key,
        _b64d(capsule["nonce"]), _b64d(capsule["tag"]),
    )
    out_path = output or "recovered.out"
    with open(out_path, "wb") as f:
        f.write(plaintext)
    print(f"Recovered plaintext written to: {out_path}")


def cmd_estimate(args):
    with open(args.infile) as f:
        capsule = json.load(f)
    t = capsule["t"]
    rate = capsule.get("estimated_squarings_per_sec")
    if rate:
        print(f"Puzzle requires {t:,} sequential squarings.")
        print(f"At the original machine's rate (~{rate:,.0f}/sec): "
              f"~{t / rate:.1f} seconds to solve.")
    else:
        print(f"Puzzle requires {t:,} sequential squarings (no rate benchmark stored).")
    print("Note: squaring is inherently SEQUENTIAL — more CPU cores or "
          "cloud servers will NOT meaningfully speed this up, only a "
          "faster single core (or the owner's trapdoor) will.")


def main():
    parser = argparse.ArgumentParser(description="Time-Lock Capsule — RSA time-lock puzzle encryption")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encrypt", help="Encrypt a file behind a time-lock puzzle")
    p_enc.add_argument("infile")
    p_enc.add_argument("--minutes", type=float, default=1.0, help="Target lock duration in minutes")
    p_enc.add_argument("--bits", type=int, default=1024, help="RSA modulus size (1024 for demo speed, 2048+ for real use)")
    p_enc.add_argument("-o", "--output", help="Output capsule path")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Solve the puzzle the slow way (brute force)")
    p_dec.add_argument("infile")
    p_dec.add_argument("-o", "--output", help="Output plaintext path")
    p_dec.set_defaults(func=cmd_decrypt)

    p_unl = sub.add_parser("unlock", help="Instantly unlock using the owner trapdoor file")
    p_unl.add_argument("infile")
    p_unl.add_argument("--owner", help="Path to .owner file (default: <infile>.owner)")
    p_unl.add_argument("-o", "--output", help="Output plaintext path")
    p_unl.set_defaults(func=cmd_unlock)

    p_est = sub.add_parser("estimate", help="Estimate solve time without solving")
    p_est.add_argument("infile")
    p_est.set_defaults(func=cmd_estimate)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
