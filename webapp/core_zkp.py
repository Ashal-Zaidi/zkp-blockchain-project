"""
core_zkp.py
==============================================================================
Shared cryptographic logic for the interactive GUI, refactored from the
original console scripts (q1_tornado_cash_zkp.py, q2_part1_pin_zkp.py,
q2_part2_merkle_anonymity.py). Behavior is identical -- only the I/O layer
changes (return values / dicts instead of console prints), so this can be
driven by a web UI instead of running top-to-bottom as a script.
"""

import hashlib
import secrets


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


# ==============================================================================
# MERKLE TREE  (shared by Question 1 and Question 2 Part 2)
# ==============================================================================

class MerkleTree:
    def __init__(self, leaves: list[str]):
        if not leaves:
            raise ValueError("Merkle tree needs at least one leaf")
        self.leaves = leaves[:]
        self.levels: list[list[str]] = [self.leaves[:]]
        self._build()

    @staticmethod
    def _hash_pair(left: str, right: str) -> str:
        return sha256_hex(left + right)

    def _build(self):
        current = self.levels[0]
        while len(current) > 1:
            if len(current) % 2 == 1:
                current = current + [current[-1]]
            next_level = [
                self._hash_pair(current[i], current[i + 1])
                for i in range(0, len(current), 2)
            ]
            self.levels.append(next_level)
            current = next_level

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def generate_proof(self, leaf_index: int) -> list[tuple[str, str]]:
        proof = []
        index = leaf_index
        for level in self.levels[:-1]:
            level = level[:]
            if len(level) % 2 == 1:
                level.append(level[-1])
            is_right = index % 2 == 1
            sibling_index = index - 1 if is_right else index + 1
            sibling = level[sibling_index]
            proof.append((sibling, "L" if is_right else "R"))
            index //= 2
        return proof

    @staticmethod
    def verify_proof(leaf: str, proof: list[tuple[str, str]], root: str) -> bool:
        current = leaf
        for sibling, side in proof:
            if side == "L":
                current = MerkleTree._hash_pair(sibling, current)
            else:
                current = MerkleTree._hash_pair(current, sibling)
        return current == root


# ==============================================================================
# QUESTION 1: TORNADO-CASH-STYLE MIXING POOL
# ==============================================================================

def generate_secret() -> str:
    return secrets.token_hex(32)


def make_commitment(secret: str) -> str:
    return sha256_hex(secret)


def make_nullifier(secret: str) -> str:
    return sha256_hex(secret + "nullifier")


class MixingPoolState:
    """
    Holds the mixing pool's state for one browser session. A plain dict
    (JSON-serializable) is used so it can be stored directly in the
    Flask session.
    """

    @staticmethod
    def new():
        return {"deposits": [], "spent_nullifiers": []}

    @staticmethod
    def tree(state) -> MerkleTree:
        return MerkleTree([d["commitment"] for d in state["deposits"]])

    @staticmethod
    def deposit(state, secret: str, user_label: str):
        commitment = make_commitment(secret)
        state["deposits"].append({"commitment": commitment, "user_label": user_label})
        index = len(state["deposits"]) - 1
        return {
            "index": index,
            "commitment": commitment,
            "user_label": user_label,
            "log": f"[DEPOSIT] {user_label} -> commitment {commitment[:16]}... stored at index {index}",
        }

    @staticmethod
    def withdraw(state, secret: str, leaf_index: int, user_label: str):
        commitment = make_commitment(secret)
        nullifier = make_nullifier(secret)

        if leaf_index < 0 or leaf_index >= len(state["deposits"]):
            return {"success": False, "reason": "Leaf index out of range.",
                    "log": f"[WITHDRAW] {user_label} -> REJECTED (index out of range)"}

        if state["deposits"][leaf_index]["commitment"] != commitment:
            return {"success": False,
                    "reason": "Commitment does not match the claimed leaf. "
                              "Either the secret is wrong, or it doesn't belong at this index.",
                    "log": f"[WITHDRAW] {user_label} -> REJECTED (commitment mismatch)"}

        tree = MixingPoolState.tree(state)
        proof = tree.generate_proof(leaf_index)
        if not MerkleTree.verify_proof(commitment, proof, tree.root):
            return {"success": False, "reason": "Merkle membership proof failed.",
                    "log": f"[WITHDRAW] {user_label} -> REJECTED (Merkle proof failed)"}

        if nullifier in state["spent_nullifiers"]:
            return {"success": False,
                    "reason": "This secret's nullifier has already been spent "
                              "(double-spend attempt).",
                    "log": f"[WITHDRAW] {user_label} -> REJECTED (nullifier already spent)"}

        state["spent_nullifiers"].append(nullifier)
        return {
            "success": True,
            "nullifier": nullifier,
            "log": f"[WITHDRAW] {user_label} -> ACCEPTED. nullifier {nullifier[:16]}... "
                   f"marked spent. Secret was never revealed to the verifier.",
        }


class ChallengeResponseZKP:
    """Interactive-style commit/challenge/response demo (Question 1 bonus)."""

    @staticmethod
    def run_round(secret: str) -> bool:
        r = secrets.token_hex(16)
        t = sha256_hex(r)
        challenge = secrets.randbelow(2)
        if challenge == 0:
            response = r
            ok = sha256_hex(response) == t
        else:
            response = sha256_hex(r + secret)
            ok = sha256_hex(r + secret) == response
        return ok

    @staticmethod
    def run_rounds(secret: str, rounds: int) -> dict:
        results = [ChallengeResponseZKP.run_round(secret) for _ in range(rounds)]
        passed = sum(results)
        return {"rounds": rounds, "passed": passed, "results": results}


# ==============================================================================
# QUESTION 2 PART 1: NON-INTERACTIVE PIN PROOF
# ==============================================================================

def random_pin() -> str:
    return f"{secrets.randbelow(10000):04d}"


class PinProof:
    @staticmethod
    def prove(pin: str, pin_commitment: str) -> dict:
        r = secrets.token_hex(16)
        commitment = sha256_hex(r)
        challenge = int(sha256_hex(commitment + pin_commitment), 16) % 2
        if challenge == 0:
            response = r
        else:
            response = sha256_hex(r + pin)
        return {"commitment": commitment, "challenge": challenge, "response": response}

    @staticmethod
    def verify(proof: dict, pin_commitment: str) -> bool:
        recomputed_challenge = int(sha256_hex(proof["commitment"] + pin_commitment), 16) % 2
        if recomputed_challenge != proof["challenge"]:
            return False
        if proof["challenge"] == 0:
            return sha256_hex(proof["response"]) == proof["commitment"]
        else:
            resp = proof["response"]
            return len(resp) == 64 and all(c in "0123456789abcdef" for c in resp)


def cheater_attempt(pin_commitment: str) -> dict:
    r = secrets.token_hex(16)
    commitment = sha256_hex(r)
    real_challenge = int(sha256_hex(commitment + pin_commitment), 16) % 2
    guessed_branch = secrets.randbelow(2)
    if guessed_branch == 0:
        response = r
    else:
        fake_pin_guess = random_pin()
        response = sha256_hex(r + fake_pin_guess)
    return {
        "commitment": commitment,
        "challenge": real_challenge,
        "response": response,
        "guessed_branch": guessed_branch,
    }


def cheater_succeeded(attempt: dict) -> bool:
    if attempt["guessed_branch"] != attempt["challenge"]:
        return False
    if attempt["challenge"] == 0:
        return sha256_hex(attempt["response"]) == attempt["commitment"]
    else:
        return len(attempt["response"]) == 64


def run_pin_experiment(pin: str, rounds: int) -> dict:
    pin_commitment = sha256_hex(pin)
    honest_pass = 0
    cheat_pass = 0
    round_log = []
    for i in range(rounds):
        proof = PinProof.prove(pin, pin_commitment)
        honest_ok = PinProof.verify(proof, pin_commitment)
        honest_pass += int(honest_ok)

        attempt = cheater_attempt(pin_commitment)
        cheat_ok = cheater_succeeded(attempt)
        cheat_pass += int(cheat_ok)

        if i < 10:  # only keep a short sample for the UI log
            round_log.append({
                "round": i + 1,
                "honest_challenge": proof["challenge"],
                "honest_ok": honest_ok,
                "cheat_challenge": attempt["challenge"],
                "cheat_guessed": attempt["guessed_branch"],
                "cheat_ok": cheat_ok,
            })

    return {
        "pin_commitment": pin_commitment,
        "rounds": rounds,
        "honest_pass": honest_pass,
        "cheat_pass": cheat_pass,
        "theoretical_all_rounds": 0.5 ** rounds,
        "sample_log": round_log,
    }


# ==============================================================================
# QUESTION 2 PART 2: MERKLE TREE ANONYMITY SET
# ==============================================================================

def build_demo_tree(n: int = 10) -> dict:
    coins = [f"coin-{i:02d}-{secrets.token_hex(6)}" for i in range(n)]
    tree = MerkleTree(coins)
    return {"coins": coins, "root": tree.root}


def merkle_verify_leaf(coins: list[str], leaf_index: int) -> dict:
    tree = MerkleTree(coins)
    leaf = coins[leaf_index]
    proof = tree.generate_proof(leaf_index)
    is_valid = MerkleTree.verify_proof(leaf, proof, tree.root)
    proof_display = [{"sibling": s[:16] + "...", "side": side} for s, side in proof]
    return {
        "leaf_index": leaf_index,
        "leaf": leaf,
        "proof": proof_display,
        "root": tree.root,
        "valid": is_valid,
    }


def merkle_verify_custom_leaf(coins: list[str], leaf_value: str, copied_proof_index: int) -> dict:
    """Negative-test helper: verify an arbitrary leaf string against a proof
    copied from a real index, to demonstrate forged leaves are rejected."""
    tree = MerkleTree(coins)
    proof = tree.generate_proof(copied_proof_index)
    is_valid = MerkleTree.verify_proof(leaf_value, proof, tree.root)
    return {"leaf": leaf_value, "valid": is_valid, "root": tree.root}
