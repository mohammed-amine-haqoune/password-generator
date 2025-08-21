#!/usr/bin/env python3
"""
password_generator.py
A simple, secure password generator using the Python standard library.

Author: You
License: MIT
"""
from __future__ import annotations

import argparse
import math
import secrets
import string
from dataclasses import dataclass

SIMILAR = set("O0l1I|S5B8G6Z2")

@dataclass
class Options:
    length: int = 16
    count: int = 1
    use_lower: bool = True
    use_upper: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_similar: bool = False

def build_pool(opts: Options) -> str:
    pool = ""
    if opts.use_lower:
        pool += string.ascii_lowercase
    if opts.use_upper:
        pool += string.ascii_uppercase
    if opts.use_digits:
        pool += string.digits
    if opts.use_symbols:
        # Keep a conservative symbol set to avoid shell/CSV pitfalls
        pool += "!@#$%^&*()-_=+[]{};:,.?/"
    if opts.exclude_similar:
        pool = "".join(ch for ch in pool if ch not in SIMILAR)
    # Deduplicate in case of overlaps (not really needed, but safe)
    pool = "".join(dict.fromkeys(pool))
    if not pool:
        raise ValueError("Character pool is empty. Enable at least one class.")
    return pool

def entropy_bits(length: int, pool_size: int) -> float:
    # Upper-bound assuming IID symbols
    if pool_size <= 0 or length <= 0:
        return 0.0
    return length * math.log2(pool_size)

def generate_one(length: int, pool: str) -> str:
    # No guaranteed-class inclusion by default (simpler & faster).
    # If needed, could add a "strict" mode to enforce at least one char from each selected set.
    return "".join(secrets.choice(pool) for _ in range(length))

def parse_args() -> Options:
    p = argparse.ArgumentParser(description="Generate secure random passwords.")
    p.add_argument("-l", "--length", type=int, default=16, help="password length (default: 16)")
    p.add_argument("-n", "--count", type=int, default=1, help="how many passwords to generate (default: 1)")
    p.add_argument("--no-lower", action="store_true", help="exclude lowercase letters a-z")
    p.add_argument("--no-upper", action="store_true", help="exclude uppercase letters A-Z")
    p.add_argument("--no-digits", action="store_true", help="exclude digits 0-9")
    p.add_argument("--no-symbols", action="store_true", help="exclude symbols")
    p.add_argument("--exclude-similar", action="store_true", help="exclude look-alike characters (O0, l1I, S5, B8, etc.)")
    p.add_argument("-o", "--output", type=str, help="write results to a file instead of stdout")

    args = p.parse_args()

    opts = Options(
        length=max(1, args.length),
        count=max(1, args.count),
        use_lower=not args.no_lower,
        use_upper=not args.no_upper,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        exclude_similar=args.exclude_similar,
    )
    return opts, args.output

def main() -> None:
    opts, output_path = parse_args()
    pool = build_pool(opts)
    H = entropy_bits(opts.length, len(pool))

    passwords = [generate_one(opts.length, pool) for _ in range(opts.count)]

    header = f"# pool_size={len(pool)}  ~entropy≈{H:.1f} bits  length={opts.length}  count={opts.count}"
    body = "\n".join(passwords)
    content = f"{header}\n{body}\n"

    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
    else:
        print(content)

if __name__ == "__main__":
    main()
