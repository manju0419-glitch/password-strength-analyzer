# Password Strength Analyzer

A mini backend project that scores password strength using entropy plus pattern detection,
exposed as a Python library, a CLI, and a REST API.

## How it works
1. **Character pool**: lowercase (26), uppercase (26), digits (10), symbols (32), unicode (+64).
2. **Pattern detection**: repeats (`aaa`), sequences (`abc`, `4321`), keyboard walks (`qwerty`).
   Each run counts as one character of effective length, not many.
3. **Entropy**: `effective_length x log2(pool_size)` bits.
4. **Common-password check**: exact matches, leetspeak-normalised matches (`P@ssw0rd` -> `password`),
   and "common base + suffix" (`password2024`) are heavily penalised.
5. **Output**: score 0-100, rating, estimated offline crack time (10^10 guesses/sec),
   issues found, and suggestions.

## Run
```bash
python cli.py                      # secure prompt (input hidden)
python cli.py "MyP@ss123" --json   # JSON output
python cli.py --generate 20        # generate and analyze a secure password

pip install -r requirements.txt
python app.py                      # API on http://127.0.0.1:5000
curl -X POST localhost:5000/analyze -H "Content-Type: application/json" \
     -d '{"password":"Tr0ub4dor&3"}'

python -m unittest discover -s tests -v
```

## API
| Method | Route | Description |
|---|---|---|
| POST | `/analyze` | body `{"password": "..."}` -> analysis JSON |
| GET | `/generate?length=16` | secure random password |
| GET | `/health` | liveness check |

## Security notes
- Passwords are never logged, stored, or cached (`Cache-Control: no-store`); CLI uses `getpass`.
- Run the API behind HTTPS in any real deployment.
- Generator uses Python's `secrets` module (CSPRNG).

## Limitations / extension ideas
- Small embedded common-password list: swap in a larger list (e.g. top 100k) or add a
  Have I Been Pwned k-anonymity range check.
- No full dictionary or name detection, so word-based passphrases and names are over-estimated.
- Add a React/HTML frontend with a live strength meter, rate limiting, and Docker packaging.
