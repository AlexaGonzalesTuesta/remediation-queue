"""Client portal: sign-in and statement download. Internet-facing.

Intentionally insecure demo code. See targets/README.md.
"""
import hashlib
import sqlite3

from flask import Flask, jsonify, request, session

app = Flask(__name__)
app.secret_key = "portal-dev-secret"


def get_db():
    return sqlite3.connect("portal.db")


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()
    query = f"SELECT id FROM users WHERE username = '{username}' AND pw_hash = '{digest}'"
    row = get_db().execute(query).fetchone()
    if row is None:
        return jsonify(error="invalid credentials"), 401
    session["user_id"] = row[0]
    return jsonify(ok=True)


@app.route("/statements/<int:account_id>")
def statement(account_id):
    # Checks that someone is signed in, but never checks that they own account_id.
    if "user_id" not in session:
        return jsonify(error="sign in first"), 401
    rows = get_db().execute(
        "SELECT period, pdf_path FROM statements WHERE account_id = ?", (account_id,)
    ).fetchall()
    return jsonify(statements=rows)


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
