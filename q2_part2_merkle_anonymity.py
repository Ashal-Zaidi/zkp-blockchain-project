"""
Question 2 - Part 2: Merkle Trees & Anonymity Sets
==============================================================================

GOAL
----
10 users each deposit a "coin" (a unique string) into a smart contract.
The contract stores these as leaves of a Merkle Tree.

We implement:
  1. A Merkle Tree builder that takes 10 deposits and computes the root.
  2. generateProof(leafIndex) -> the sibling path for that leaf.
  3. verifyProof(leaf, proof, root) -> confirms membership WITHOUT
     revealing/needing leafIndex.
  4. A demonstration of verification succeeding for 3 different leaves,
     with a "screenshot equivalent" console printout.
  5. A written answer to the critical question about anonymity sets.

This reuses the same MerkleTree implementation introduced in Question 1
(copied here standalone so this file can be graded/run independently).
"""

import hashlib


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


class MerkleTree:
    """Same binary Merkle tree as in Question 1 -- see that file for full
    design notes. Reproduced here so Part 2 is self-contained."""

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
        """
        generateProof(leafIndex): returns the Merkle path as a list of
        (sibling_hash, side) tuples. `side` tells the verifier whether
        the sibling sits to the Left or Right of the running hash at
        that level, which is needed to recompute the root correctly.
        """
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
        """
        verifyProof(leaf, proof, root): recomputes the root from the leaf
        and its sibling path. Notice the signature: ONLY leaf, proof, and
        root are needed. The leaf's INDEX in the tree is never passed in
        and never needed -- this is exactly what makes the proof
        compatible with anonymity: you can prove "my coin is somewhere in
        this tree" without saying where.
        """
        current = leaf
        for sibling, side in proof:
            if side == "L":
                current = MerkleTree._hash_pair(sibling, current)
            else:
                current = MerkleTree._hash_pair(current, sibling)
        return current == root


# ==============================================================================
# DEMO: 10 deposits, build tree, verify 3 different leaves
# ==============================================================================

def main():
    print("=" * 70)
    print("QUESTION 2 PART 2 -- MERKLE TREE ANONYMITY SET (10 deposits)")
    print("=" * 70)

    # 10 unique "coins" -- in a real system these would be commitments
    # like Question 1's H(secret); here we use simple labelled strings
    # per the assignment's literal wording ("unique string").
    coins = [f"coin-{i:02d}-{sha256_hex('seed' + str(i))[:12]}" for i in range(10)]

    print("\nDeposits (leaves), in order:")
    for i, c in enumerate(coins):
        print(f"  [{i}] {c}")

    tree = MerkleTree(coins)
    print(f"\nMerkle root computed from all 10 deposits:\n  {tree.root}")

    # --- Verify 3 different leaves (the "screenshot" requirement) ---
    test_indices = [0, 4, 9]  # first, middle, last
    print("\n" + "-" * 70)
    print("VERIFICATION RUNS (3 different leaves)")
    print("-" * 70)

    results = []
    for idx in test_indices:
        leaf = coins[idx]
        proof = tree.generate_proof(idx)
        is_valid = MerkleTree.verify_proof(leaf, proof, tree.root)
        results.append(is_valid)

        print(f"\nVerifying leaf index {idx}:")
        print(f"  leaf  = {leaf}")
        print(f"  proof = {[(s[:10] + '...', side) for s, side in proof]}")
        print(f"  root  = {tree.root[:24]}...")
        print(f"  RESULT: {'VALID — leaf is a member of the tree' if is_valid else 'INVALID'}")

    print("\n" + "=" * 70)
    if all(results):
        print("All 3 verification runs SUCCEEDED.")
    else:
        print("WARNING: at least one verification FAILED -- check implementation.")
    print("=" * 70)

    # --- Also demonstrate that a forged/unknown leaf is correctly rejected ---
    print("\nNegative test -- an outsider tries to fake membership with an")
    print("unrelated string and ANY proof copied from leaf 0:")
    fake_leaf = "not-a-real-deposit"
    fake_proof = tree.generate_proof(0)
    fake_ok = MerkleTree.verify_proof(fake_leaf, fake_proof, tree.root)
    print(f"  RESULT: {'VALID (BUG!)' if fake_ok else 'INVALID — correctly rejected'}")


if __name__ == "__main__":
    main()


"""
==============================================================================
CRITICAL QUESTION (WRITTEN ANSWER)
==============================================================================

Q: "If an outsider sees only the root and a valid proof, can they
    determine which leaf was spent? Why or why not? What is the
    'anonymity set' size here?"

A:

No -- an outsider who sees only the Merkle ROOT and a valid PROOF
cannot determine which specific leaf (deposit) the proof corresponds
to, PROVIDED the proof is presented together with the leaf value itself
in a form that doesn't otherwise identify the depositor (e.g. the leaf
is a commitment hash, not a name).

Here's why:

1. verifyProof(leaf, proof, root) only checks that recomputing the path
   from `leaf` upward, using the sibling hashes in `proof`, reproduces
   `root`. The function never looks at -- and never needs -- the leaf's
   position/index in the tree. Any of the 10 leaves could, in principle,
   produce a valid-looking proof of *some* length with *some* set of
   siblings; what makes a SPECIFIC proof convincing is that it's
   internally consistent with the actual tree, which only someone who
   was given a real proof (i.e., an actual depositor) could produce.

2. Critically, the sibling HASHES revealed in a proof are just hashes of
   *other* leaves (or sub-trees) -- they don't reveal which original
   coin/secret produced them, because hashing is one-way. So even
   though the outsider sees, say, 4 sibling hashes (for a 10-leaf, i.e.
   ~4-level tree), those hashes don't map back to "Alice's coin" or
   "Bob's coin" in any way the outsider can read off directly.

3. What DOES leak, and what does not:
   - What leaks: the outsider learns *that a withdrawal happened* and
     *that the spender owns one of the 10 deposits in this tree* (this
     is unavoidable -- the proof's whole job is to attest membership).
   - What does NOT leak: which of the 10 it is. The proof's shape
     (which siblings, which sides) does technically correspond to one
     specific path through the tree -- so if the verifier is also
     given the leaf's index (as our generateProof(leafIndex) does
     internally to build the path), THAT WOULD leak the position. This
     is exactly why real systems (and our Question 1 withdraw() flow)
     are careful to NOT publish the index alongside the proof; only
     (leaf, proof, root) are made public. As long as the index is kept
     private and the leaf itself is an opaque commitment (not a
     human-readable label), the position is not directly recoverable
     from the public proof.

   (Nuance for full rigor: in our simplified scheme, if an outsider
   already knows the full list of 10 original deposits AND is given a
   *specific* proof, they could in principle try recomputing the path
   for each of the 10 known leaves and see which one reproduces the
   exact same sibling sequence -- this would re-identify the leaf. Real
   systems close this gap by using a zk-SNARK to prove "I know a valid
   (leaf, path) pair for this root" WITHOUT revealing the path or leaf
   at all, only a constant-size cryptographic proof. Our hash-only
   version is a pedagogical simplification of that -- this is exactly
   the gap that zk-SNARKs (e.g. in real Tornado Cash) are designed to
   close.)

4. ANONYMITY SET SIZE:
   The anonymity set is the number of leaves (deposits) that are
   indistinguishable as the possible source of a given withdrawal --
   i.e., everyone who deposited into the SAME tree/root before the
   withdrawal. With 10 deposits in this tree, the anonymity set size is
   10: from the public root and a hash-only proof of "membership" alone
   (ignoring the nuance above), the withdrawal could, as far as an
   outsider can tell, correspond to any one of the 10 depositors.

   In general: anonymity_set_size = number_of_deposits_in_the_tree.
   This is precisely why real privacy pools encourage MANY users to
   deposit into the same pool/tree before withdrawing -- a tree with
   10,000 deposits gives a much stronger anonymity guarantee than one
   with only 10, because the "any one of N" pool that a withdrawal could
   have come from is much larger.
==============================================================================
"""
