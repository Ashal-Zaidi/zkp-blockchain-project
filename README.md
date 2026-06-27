# Privacy-Preserving Transactions with Zero-Knowledge Proofs

A blockchain/cryptography project implementing privacy-preserving
transaction systems using Zero-Knowledge Proofs (ZKPs), inspired by
Tornado Cash. Covers two assignment questions, delivered both as
standalone console scripts and as an interactive web GUI.

## What's inside

| Item | Description |
|---|---|
| `webapp/` | Interactive browser-based GUI (Flask) covering all three tasks below |
| `q1_tornado_cash_zkp.py` | **Question 1** — Tornado Cash-style mixing pool: commitments, nullifiers, Merkle tree, challenge-response ZKP, attack simulations |
| `q2_part1_pin_zkp.py` | **Question 2, Part 1** — Non-interactive proof of knowing a 4-digit PIN without revealing it |
| `q2_part2_merkle_anonymity.py` | **Question 2, Part 2** — Merkle tree over 10 deposits, membership proofs, anonymity set analysis |
| `Blockchain_ZKP_Project_Report.docx` | Written report: design summaries, sample output, and the required written explanations |

## Running the console scripts

No dependencies beyond the Python standard library:

```bash
python3 q1_tornado_cash_zkp.py
python3 q2_part1_pin_zkp.py
python3 q2_part2_merkle_anonymity.py
```

## Running the interactive GUI

```bash
cd webapp
pip install flask
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser. Three tabs:

- **Tornado Pool** — deposit, withdraw with proof, run challenge-response
  rounds, and trigger live attack simulations (random guess, replay/double-
  spend, wrong-index mismatch).
- **PIN Proof** — set a 4-digit PIN, run an honest-vs-cheating-prover
  experiment over any number of rounds.
- **Merkle Anonymity** — view a 10-leaf Merkle tree, verify membership
  proofs, and attempt a forged-leaf attack.

See `webapp/README.md` for more detail on how the GUI is organized.

## Core concepts demonstrated

- **Hash commitments** — committing to a secret without revealing it
  (`commitment = H(secret)`)
- **Nullifiers** — preventing double-spending without linking withdrawals
  back to deposits
- **Merkle trees** — proving membership in a set without revealing
  position (anonymity sets)
- **Challenge-response / Fiat-Shamir** — interactive and non-interactive
  zero-knowledge proof constructions
- **Soundness & completeness** — empirically demonstrated via repeated-round
  experiments and attack simulations

## Disclaimer

This is an educational implementation built with plain SHA-256 hashing to
illustrate the concepts behind real privacy protocols. It is **not**
cryptographically equivalent to production systems like real Tornado Cash,
which use zk-SNARKs for stronger, succinct, fully non-revealing proofs.
Simplifications are explicitly flagged in the code comments and report.
