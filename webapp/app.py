"""
app.py — Flask backend for the interactive ZKP demo GUI.

Session state holds:
  - q1_pool: the Question 1 mixing pool (deposits + spent nullifiers)
  - q1_secrets: a server-side map of label -> secret, ONLY so the demo
    buttons can auto-fill known users' secrets for convenience. In a real
    system this would never happen -- secrets live in the user's wallet,
    not the server. We keep this clearly separated from the pool's
    actual public state.
  - q2_pin / q2_pin_commitment: the current demo PIN for Question 2 Part 1
  - q2_tree_coins: the 10 demo deposit strings for Question 2 Part 2
"""

from flask import Flask, render_template, request, jsonify, session
import secrets as pysecrets

import core_zkp as zkp

app = Flask(__name__)
app.secret_key = pysecrets.token_hex(16)


def ensure_session():
    if "q1_pool" not in session:
        session["q1_pool"] = zkp.MixingPoolState.new()
    if "q1_secrets" not in session:
        session["q1_secrets"] = {}
    if "q2_pin" not in session:
        pin = zkp.random_pin()
        session["q2_pin"] = pin
        session["q2_pin_commitment"] = zkp.sha256_hex(pin)
    if "q2_tree" not in session:
        session["q2_tree"] = zkp.build_demo_tree(10)


@app.route("/")
def index():
    ensure_session()
    return render_template("index.html")


# ==============================================================================
# QUESTION 1 ENDPOINTS
# ==============================================================================

@app.route("/api/q1/state")
def q1_state():
    ensure_session()
    pool = session["q1_pool"]
    tree_root = None
    if pool["deposits"]:
        tree_root = zkp.MixingPoolState.tree(pool).root
    return jsonify({
        "deposits": pool["deposits"],
        "spent_count": len(pool["spent_nullifiers"]),
        "root": tree_root,
        "known_users": list(session["q1_secrets"].keys()),
    })


@app.route("/api/q1/deposit", methods=["POST"])
def q1_deposit():
    ensure_session()
    data = request.get_json(force=True)
    user_label = (data.get("user_label") or "user").strip()[:24]
    custom_secret = (data.get("secret") or "").strip()

    secret = custom_secret if custom_secret else zkp.generate_secret()

    pool = session["q1_pool"]
    result = zkp.MixingPoolState.deposit(pool, secret, user_label)
    session["q1_pool"] = pool

    secrets_map = session["q1_secrets"]
    secrets_map[user_label] = {"secret": secret, "index": result["index"]}
    session["q1_secrets"] = secrets_map

    result["secret_for_display"] = secret  # shown once, like a real wallet would
    return jsonify(result)


@app.route("/api/q1/withdraw", methods=["POST"])
def q1_withdraw():
    ensure_session()
    data = request.get_json(force=True)
    secret = (data.get("secret") or "").strip()
    leaf_index = data.get("leaf_index")
    user_label = (data.get("user_label") or "withdrawer").strip()[:24]

    if not secret or leaf_index is None:
        return jsonify({"success": False, "reason": "Secret and leaf index are required."})

    pool = session["q1_pool"]
    result = zkp.MixingPoolState.withdraw(pool, secret, int(leaf_index), user_label)
    session["q1_pool"] = pool
    return jsonify(result)


@app.route("/api/q1/challenge_response", methods=["POST"])
def q1_challenge_response():
    ensure_session()
    data = request.get_json(force=True)
    secret = (data.get("secret") or "").strip()
    rounds = int(data.get("rounds", 20))
    rounds = max(1, min(rounds, 200))

    if not secret:
        return jsonify({"error": "Secret is required."}), 400

    result = zkp.ChallengeResponseZKP.run_rounds(secret, rounds)
    return jsonify(result)


@app.route("/api/q1/attack/<kind>", methods=["POST"])
def q1_attack(kind):
    ensure_session()
    pool = session["q1_pool"]
    data = request.get_json(force=True) or {}

    if not pool["deposits"]:
        return jsonify({"success": False, "reason": "Pool is empty — make a deposit first."})

    if kind == "guess":
        fake_secret = zkp.generate_secret()
        target_index = int(data.get("leaf_index", 0))
        result = zkp.MixingPoolState.withdraw(pool, fake_secret, target_index, "attacker")

    elif kind == "replay":
        secret = (data.get("secret") or "").strip()
        leaf_index = int(data.get("leaf_index", 0))
        if not secret:
            return jsonify({"success": False, "reason": "Need the real secret to replay it."})
        result = zkp.MixingPoolState.withdraw(pool, secret, leaf_index, "replay-attacker")

    elif kind == "mismatch":
        secret = (data.get("secret") or "").strip()
        wrong_index = int(data.get("wrong_index", 0))
        if not secret:
            return jsonify({"success": False, "reason": "Need a secret to test against the wrong index."})
        result = zkp.MixingPoolState.withdraw(pool, secret, wrong_index, "mismatch-attacker")

    else:
        return jsonify({"success": False, "reason": f"Unknown attack type '{kind}'."}), 400

    session["q1_pool"] = pool
    return jsonify(result)


@app.route("/api/q1/reset", methods=["POST"])
def q1_reset():
    session["q1_pool"] = zkp.MixingPoolState.new()
    session["q1_secrets"] = {}
    return jsonify({"ok": True})


# ==============================================================================
# QUESTION 2 PART 1 ENDPOINTS
# ==============================================================================

@app.route("/api/q2p1/state")
def q2p1_state():
    ensure_session()
    return jsonify({"pin_commitment": session["q2_pin_commitment"]})


@app.route("/api/q2p1/new_pin", methods=["POST"])
def q2p1_new_pin():
    data = request.get_json(force=True) or {}
    custom_pin = (data.get("pin") or "").strip()
    if custom_pin:
        if not (custom_pin.isdigit() and len(custom_pin) == 4):
            return jsonify({"error": "PIN must be exactly 4 digits."}), 400
        pin = custom_pin
    else:
        pin = zkp.random_pin()
    session["q2_pin"] = pin
    session["q2_pin_commitment"] = zkp.sha256_hex(pin)
    return jsonify({"pin_commitment": session["q2_pin_commitment"]})


@app.route("/api/q2p1/run", methods=["POST"])
def q2p1_run():
    ensure_session()
    data = request.get_json(force=True) or {}
    rounds = int(data.get("rounds", 100))
    rounds = max(1, min(rounds, 1000))

    pin = session["q2_pin"]
    result = zkp.run_pin_experiment(pin, rounds)
    return jsonify(result)


@app.route("/api/q2p1/reveal_pin")
def q2p1_reveal_pin():
    """For demo transparency only -- a real verifier would NEVER have this
    endpoint. Included so the user can see the actual PIN was real."""
    ensure_session()
    return jsonify({"pin": session["q2_pin"]})


# ==============================================================================
# QUESTION 2 PART 2 ENDPOINTS
# ==============================================================================

@app.route("/api/q2p2/state")
def q2p2_state():
    ensure_session()
    tree_data = session["q2_tree"]
    return jsonify({"coins": tree_data["coins"], "root": tree_data["root"]})


@app.route("/api/q2p2/rebuild", methods=["POST"])
def q2p2_rebuild():
    session["q2_tree"] = zkp.build_demo_tree(10)
    tree_data = session["q2_tree"]
    return jsonify({"coins": tree_data["coins"], "root": tree_data["root"]})


@app.route("/api/q2p2/verify", methods=["POST"])
def q2p2_verify():
    ensure_session()
    data = request.get_json(force=True)
    leaf_index = int(data.get("leaf_index", 0))
    coins = session["q2_tree"]["coins"]
    if leaf_index < 0 or leaf_index >= len(coins):
        return jsonify({"error": "leaf_index out of range"}), 400
    result = zkp.merkle_verify_leaf(coins, leaf_index)
    return jsonify(result)


@app.route("/api/q2p2/verify_forged", methods=["POST"])
def q2p2_verify_forged():
    ensure_session()
    data = request.get_json(force=True) or {}
    fake_leaf = (data.get("leaf") or "not-a-real-deposit").strip()
    copied_proof_index = int(data.get("copied_proof_index", 0))
    coins = session["q2_tree"]["coins"]
    result = zkp.merkle_verify_custom_leaf(coins, fake_leaf, copied_proof_index)
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
