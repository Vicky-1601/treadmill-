import os, secrets
from datetime import datetime, timezone
from functools import wraps
import certifi
from flask import Flask, render_template, request, jsonify, session
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config.update(SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
                  SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.getenv("RENDER")))
client = None

def db():
    global client
    if client is None:
        uri = os.getenv("MONGO_URI", "mongodb://localhost:27017")
        tls = {"tlsCAFile": certifi.where()} if uri.startswith("mongodb+srv") else {}
        client = MongoClient(uri, tz_aware=True, **tls)
    return client[os.getenv("DB_NAME", "treadmilldb")]

def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if "user" not in session:
            return jsonify(error="Log in to save and see results."), 401
        return view(*a, **kw)
    return wrapper

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/me")
def me():
    return jsonify(user=session.get("name"))

@app.post("/api/<any(register,login):action>")
def auth(action):
    data = request.get_json(silent=True) or {}
    name, pw = str(data.get("username", "")).strip(), str(data.get("password", ""))
    if not 3 <= len(name) <= 40 or len(pw) < 8:
        return jsonify(error="Username needs 3 to 40 characters, password at least 8."), 400
    key = name.lower()
    if action == "register":
        try:
            db().users.insert_one({"_id": key, "username": name,
                                   "password_hash": generate_password_hash(pw)})
        except DuplicateKeyError:
            return jsonify(error="That username is taken."), 409
    user = db().users.find_one({"_id": key})
    if not user or not check_password_hash(user["password_hash"], pw):
        return jsonify(error="Wrong username or password."), 401
    session.clear()
    session.update(user=key, name=user["username"])
    return jsonify(ok=True)

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@app.post("/api/results")
@login_required
def save_result():
    d = request.get_json(silent=True) or {}
    athlete = str(d.get("athlete", "")).strip()[:40]
    nums = {k: d.get(k) for k in ("seconds", "lean", "arm", "foot", "cadence", "distance", "incline")}
    limits = {"seconds": 3600, "lean": 100, "arm": 100, "foot": 100, "cadence": 300, "distance": 100000, "incline": 15}
    ok = athlete and d.get("status") in ("completed", "stopped") and all(
        (v is None and k != "seconds") or (isinstance(v, (int, float)) and 0 <= v <= limits[k])
        for k, v in nums.items())
    if not ok:
        return jsonify(error="Invalid result."), 400
    db().results.insert_one({"user": session["user"], "athlete": athlete, "status": d["status"],
                             "created_at": datetime.now(timezone.utc), **nums})
    return jsonify(ok=True)

@app.get("/api/results")
@login_required
def results():
    rows = db().results.find({"user": session["user"]}, {"_id": 0, "user": 0}).sort("created_at", 1)
    return jsonify([{**r, "created_at": r["created_at"].isoformat()} for r in rows])

@app.delete("/api/results")
@login_required
def clear_results():
    db().results.delete_many({"user": session["user"]})
    return jsonify(ok=True)

PROTOCOLS = ("Walk Test", "Standard Run", "VO2 Verification", "HIIT Check", "Custom")

@app.route("/api/treadmill", methods=["GET", "POST", "DELETE"])
@login_required
def treadmill():
    mine = {"user": session["user"]}
    if request.method == "DELETE":
        db().attempts.delete_many(mine)
        return jsonify(ok=True)
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        limits = {"duration_seconds": 3600, "avg_speed": 30, "avg_cadence": 300, "violations": 10000}
        protocol, reason = d.get("protocol"), str(d.get("ended_reason", ""))
        if protocol not in PROTOCOLS or not reason.replace("_", "").isalpha() or len(reason) > 30 or not all(
                isinstance(d.get(k), (int, float)) and 0 <= d[k] <= top for k, top in limits.items()):
            return jsonify(error="Invalid result."), 400
        db().attempts.insert_one({**mine, "protocol": protocol, "ended_reason": reason,
                                  "created_at": datetime.now(timezone.utc), **{k: d[k] for k in limits}})
        return jsonify(ok=True)
    rows = db().attempts.find(mine, {"_id": 0, "user": 0}).sort("created_at", 1)
    return jsonify([{**r, "created_at": r["created_at"].isoformat()} for r in rows])

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
