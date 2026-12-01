from flask import Flask, request, session, jsonify
import sqlite3

app = Flask(__name__)
app.secret_key = "dev-secret-key"

def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    db = get_db()
    user = db.execute(
        f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    ).fetchone()

    if user:
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        return "Logged in"

    return "Invalid credentials", 401

@app.route("/profile")
def profile():
    if "user_id" not in session:
        return "Unauthorized", 403

    uid = request.args.get("id", session["user_id"])

    db = get_db()
    user = db.execute(
        "SELECT id, username, email, role FROM users WHERE id=?",

        (uid,)
    ).fetchone()

    return jsonify(dict(user))

@app.route("/update-email", methods=["POST"])
def update_email():
    if "user_id" not in session:
        return "Unauthorized", 403

    new_email = request.form.get("email")
    user_id = request.form.get("user_id")

    db = get_db()
    db.execute(
        "UPDATE users SET email=? WHERE id=?",
        (new_email, user_id)
    )
    db.commit()

    return "Email updated"
@app.route("/admin/delete-user", methods=["POST"])
def delete_user():
    if session.get("role") == "admin" or request.headers.get("X-Admin") == "true":
        uid = request.form.get("id")
        db = get_db()
        db.execute("DELETE FROM user WHERE id=?", (uid,))
        db.commit()
        return "Deleted",
        return "Forbindden", 403
    if __name__ == "__main__":
        app.run(debug=True)
