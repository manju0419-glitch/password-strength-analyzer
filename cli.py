"""Command-line interface: python cli.py [password] [--json] | --generate N"""
import argparse
import getpass
import json

from analyzer import analyze, generate_password

BAR = 30


def main():
    p = argparse.ArgumentParser(description="Password Strength Analyzer")
    p.add_argument("password", nargs="?", help="omit to be prompted securely")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--generate", type=int, metavar="LEN", help="generate a strong password")
    args = p.parse_args()

    if args.generate:
        pw = generate_password(args.generate)
        print("Generated:", pw)
    else:
        pw = args.password if args.password is not None else getpass.getpass("Password: ")

    r = analyze(pw)
    if args.json:
        print(json.dumps(r.to_dict(), indent=2))
        return
    filled = round(r.score / 100 * BAR)
    print(f"\n[{'#' * filled}{'-' * (BAR - filled)}] {r.score}/100  {r.rating}")
    print(f"Length: {r.length}   Entropy: {r.entropy_bits} bits   Offline crack time: {r.crack_time}")
    if r.issues:
        print("\nIssues:")
        for i in r.issues:
            print("  -", i)
    if r.suggestions:
        print("\nSuggestions:")
        for s in r.suggestions:
            print("  -", s)


if __name__ == "__main__":
    main()
