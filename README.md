
# Password Cracker Using Python
---

## Overview

An educational Python project that demonstrates how hashed passwords can be evaluated for strength by attempting to recover their original plaintext using controlled, ethical techniques. The tool supports two modes: *wordlist (dictionary) attacks* and *brute-force-style* generation (configurable scope). The focus of this project is learning — how hash functions work, why weak passwords are dangerous, and how to defend systems against such attacks.

This repository is intended for responsible use by students, penetration testers with explicit authorization, and developers who want to audit their own systems. **Do not** use this tool to access accounts, systems, or data you do not own or do not have permission to test.

---

## Features

* Accepts a target hash and hash algorithm (e.g., MD5, SHA-1, SHA-256)
* Dictionary (wordlist) attack mode with optional common password mangling
* Configurable password generation parameters for small-scale brute-force experiments (length, character sets)
* Multi-threading to speed up hash comparisons
* Result reporting (matched password, time taken, stats)
* Defensive utilities: password strength checker and guidance on secure password storage

---

## Requirements

* Python 3.8+
* `hashlib` (standard library)
* `argparse` (standard library)
* `concurrent.futures` (standard library) or `threading`
* Optional: `tqdm` for progress bars

> **Important:** Use this tool only on hashes you are authorized to test. Unauthorized cracking attempts are illegal and unethical.

---

## Installation

1. Clone the repository:

```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
```

2. Install optional dependencies:

```bash
pip install -r requirements.txt
```

`requirements.txt` example (optional packages):

```
tqdm
```

---

## Usage

Basic CLI examples (replace placeholders with your authorized test data):

```bash
# Dictionary attack
python3 cracker.py --hash <TARGET_HASH> --algo sha256 --mode wordlist --wordlist common-passwords.txt

# Brute-force-style experiment (small scope)
python3 cracker.py --hash <TARGET_HASH> --algo md5 --mode generate --min-len 1 --max-len 5 --charset lowercase,digits
```

The tool will report whether a plaintext match was found, the matching plaintext (if any), and runtime statistics.

---

## How it works (high level)

1. **Input:** The user supplies the target hash and selects the hashing algorithm.
2. **Candidate generation:** Depending on mode, candidates come from a wordlist or a configurable generator that produces password candidates within a constrained space.
3. **Hashing & comparison:** Each candidate is hashed with the chosen algorithm and compared to the target hash.
4. **Concurrency:** A pool of worker threads tests candidates in parallel to improve throughput.
5. **Result handling:** On a match, the plaintext is reported and scanning stops (or continues if configured to find multiple matches).

This project purposefully avoids implementing large-scale or highly optimized cracking techniques. It is designed to be educational and to encourage defensive improvements (stronger password policies, salted hashes, key stretching, etc.).

---

## Design notes & best practices

* **Hash algorithms:** Demonstrate weak algorithms (MD5, SHA-1) vs. modern best practices (bcrypt, Argon2). The tool should *not* be used to downgrade or circumvent secure password storage — instead, use it to demonstrate why salts & slow KDFs matter.
* **Salt handling:** Real systems salt passwords. To test salted hashes, provide salt handling in a controlled test environment only.
* **Scope limits:** Restrict brute-force experiments to very small search spaces to avoid creating tools that could be misused.
* **Rate limiting / ethical conduct:** When testing against remote services, always obtain permission and respect rate limits and terms of service.
  
---

## Output example

```
Target hash: 5e884898da28047151d0e56f8dc6292773603d0d6aabbddf... (truncated)
Mode: wordlist
Status: Match found
Plaintext: password123
Time: 4.12s
Candidates tested: 8,345
```

---

## Legal & Ethical Notice

This project is for learning and authorized security testing only. Never use password cracking techniques against systems, accounts, or data without explicit permission. Unauthorized attacks are illegal in many jurisdictions. Maintain full transparency and obtain written authorization for any penetration testing.

---


## License

Released under the MIT License. See `LICENSE` for details.

---

