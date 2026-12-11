# Conventional RSA Baseline

This folder contains a standalone conventional two-prime RSA key-generation
baseline. It is kept separate from the segmented experiment so that the
baseline remains easy to inspect, run, and compare.

## Method

1. Generate a random factor candidate with its top two bits set and its
   least-significant bit set (odd).
2. Reject a candidate if 65537 has no inverse modulo candidate minus one.
3. Apply SymPy's probable-prime test; repeat until a prime is found.
4. Generate a second distinct prime using the same process.
5. Compute the modulus and private exponent using the Carmichael function.

This is the conventional baseline used for comparison with the repository's
segmented prime-generation experiment. It intentionally shares the same
candidate constraints, exponent, SymPy primality test, and RSA round-trip
checks to make the comparison more controlled.

## Run

From the repository root:

```bash
python -m pip install -r requirements.txt
python "Conventional Code/conventional_rsa.py" --samples 100 --factor-bits 256
```

For a 2048-bit modulus, use `--factor-bits 1024`.

The script writes `conventional-results.json` and
`conventional-results.csv` in the current working directory by default.

## Limitations

This is a research baseline, not a production RSA implementation. It uses
Python big integers and SymPy probable-prime testing, and its round-trip test
uses raw RSA without OAEP or PSS padding. Use a vetted cryptographic library
for real applications.
