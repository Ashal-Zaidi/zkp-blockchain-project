# Zero-Knowledge Proof Lab — Interactive GUI

This is a browser-based, interactive version of the blockchain/ZKP project,
covering both assignment questions:

- **Tornado Pool** (Question 1) — deposit, withdraw, mixing, nullifiers,
  challenge-response rounds, and live attack simulations.
- **PIN Proof** (Question 2, Part 1) — non-interactive proof of knowing a
  4-digit PIN, with an honest-vs-cheating-prover experiment you can run for
  any number of rounds.
- **Merkle Anonymity** (Question 2, Part 2) — a 10-leaf Merkle tree with
  membership verification and a forged-leaf negative test.

## Running it

You need Python 3.10+ and Flask.

```bash
pip install flask
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## How it's organized

```
webapp/
├── app.py            Flask routes (the web server)
├── core_zkp.py       All the actual ZKP / Merkle tree / pool logic
├── templates/
│   └── index.html    Single-page app shell (3 tabs)
└── static/
    ├── style.css     Visual design (dark, terminal-inspired theme)
    └── app.js        Front-end logic — calls the API, updates the page
```

`core_zkp.py` is a direct refactor of the original console scripts
(`q1_tornado_cash_zkp.py`, `q2_part1_pin_zkp.py`, `q2_part2_merkle_anonymity.py`)
— same cryptographic logic, just returning data instead of printing it, so a
UI can drive it interactively instead of running top-to-bottom.

## Notes on the demo conveniences

A couple of things are intentionally different from a real production system,
done for usability in this teaching demo — both are called out in the UI too:

- **Deposit secrets are shown back to you in the form.** A real wallet would
  generate and store this locally; here it's surfaced so you can copy it
  into the withdraw form without juggling terminal output.
- **"Reveal PIN" button (Question 2 Part 1).** A real verifier would never
  have access to this. It exists purely so you can confirm the protocol is
  using a genuine secret PIN behind the scenes.

Each browser session gets its own independent pool / PIN / tree (stored in
the Flask session), so opening the app in two different browsers will not
share state.
