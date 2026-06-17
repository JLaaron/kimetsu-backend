"""
API centrale du launcher.
Gère : candidatures whitelist, tickets support, et un panel staff minimal.

A héberger sur un serveur accessible par tous les joueurs (VPS, Render,
Railway...). Le launcher (main.py) appelle cette API en HTTP.

Lancement local pour test :
    pip install -r requirements.txt
    python server.py
"""

import os
import sqlite3
import time
import secrets
import json
import hashlib
import hmac
from contextlib import closing
from functools import wraps

from flask import Flask, request, jsonify, g, render_template_string

DB_PATH = os.environ.get("DB_PATH", "launcher.db")
STAFF_TOKEN = os.environ.get("STAFF_TOKEN", "changeme-staff-token")

app = Flask(__name__)


# ==================== Mots de passe (hash sécurisé) ====================

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password, stored_hash):
    try:
        salt, digest_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return hmac.compare_digest(candidate.hex(), digest_hex)


# ==================== Base de données ====================

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                pseudo TEXT NOT NULL UNIQUE,
                pseudo_lower TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                avatar_color TEXT DEFAULT '#5b8cff',
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS applications (
                id TEXT PRIMARY KEY,
                player_id TEXT NOT NULL,
                pseudo TEXT NOT NULL,
                answers_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                refusal_reason TEXT DEFAULT '',
                refusal_count INTEGER DEFAULT 0,
                next_attempt_at INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS tickets (
                id TEXT PRIMARY KEY,
                player_id TEXT NOT NULL,
                pseudo TEXT NOT NULL,
                category TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )
        """)
        db.commit()


# ==================== Auth staff (très simple) ====================

def require_staff(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-Staff-Token", "")
        if token != STAFF_TOKEN:
            return jsonify({"ok": False, "message": "Non autorisé."}), 401
        return f(*args, **kwargs)
    return wrapper


def get_user_from_session(token):
    if not token:
        return None
    db = get_db()
    row = db.execute(
        """SELECT u.* FROM sessions s
           JOIN users u ON u.id = s.user_id
           WHERE s.token = ?""",
        (token,),
    ).fetchone()
    return row


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-Session-Token", "")
        user = get_user_from_session(token)
        if user is None:
            return jsonify({"ok": False, "message": "Session invalide, reconnecte-toi."}), 401
        g.current_user = user
        return f(*args, **kwargs)
    return wrapper


def require_admin(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("X-Session-Token", "")
        user = get_user_from_session(token)
        if user is None:
            return jsonify({"ok": False, "message": "Session invalide, reconnecte-toi."}), 401
        if not user["is_admin"]:
            return jsonify({"ok": False, "message": "Accès réservé aux administrateurs."}), 403
        g.current_user = user
        return f(*args, **kwargs)
    return wrapper


def user_public(user_row):
    return {
        "id": user_row["id"],
        "pseudo": user_row["pseudo"],
        "avatar_color": user_row["avatar_color"],
        "is_admin": bool(user_row["is_admin"]),
    }


# ==================== Routes : Authentification ====================

@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = request.get_json(force=True) or {}
    pseudo = (data.get("pseudo") or "").strip()
    password = data.get("password") or ""
    avatar_color = data.get("avatar_color") or "#5b8cff"

    if not pseudo or len(pseudo) > 20:
        return jsonify({"ok": False, "message": "Pseudo invalide (1 à 20 caractères)."}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "message": "Le mot de passe doit faire au moins 6 caractères."}), 400

    db = get_db()
    pseudo_lower = pseudo.lower()

    existing = db.execute("SELECT id FROM users WHERE pseudo_lower = ?", (pseudo_lower,)).fetchone()
    if existing is not None:
        return jsonify({"ok": False, "message": "Ce pseudo est déjà utilisé."}), 400

    user_count = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    is_admin = 1 if user_count == 0 else 0

    user_id = secrets.token_hex(8)
    now = int(time.time())
    db.execute(
        """INSERT INTO users (id, pseudo, pseudo_lower, password_hash, avatar_color, is_admin, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (user_id, pseudo, pseudo_lower, hash_password(password), avatar_color, is_admin, now),
    )

    session_token = secrets.token_hex(24)
    db.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
        (session_token, user_id, now),
    )
    db.commit()

    user_row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    return jsonify({"ok": True, "session_token": session_token, "user": user_public(user_row)})


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(force=True) or {}
    pseudo = (data.get("pseudo") or "").strip()
    password = data.get("password") or ""

    db = get_db()
    user_row = db.execute("SELECT * FROM users WHERE pseudo_lower = ?", (pseudo.lower(),)).fetchone()

    if user_row is None or not verify_password(password, user_row["password_hash"]):
        return jsonify({"ok": False, "message": "Pseudo ou mot de passe incorrect."}), 401

    session_token = secrets.token_hex(24)
    now = int(time.time())
    db.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
        (session_token, user_row["id"], now),
    )
    db.commit()

    return jsonify({"ok": True, "session_token": session_token, "user": user_public(user_row)})


@app.route("/api/auth/me", methods=["GET"])
@require_auth
def auth_me():
    return jsonify({"ok": True, "user": user_public(g.current_user)})


# ==================== Routes joueur : Whitelist ====================

@app.route("/api/whitelist/state", methods=["GET"])
@require_auth
def whitelist_state():
    user_id = g.current_user["id"]

    db = get_db()
    row = db.execute(
        "SELECT * FROM applications WHERE player_id = ? ORDER BY created_at DESC LIMIT 1",
        (user_id,),
    ).fetchone()

    if row is None:
        return jsonify({"ok": True, "status": "none"})

    now = int(time.time())
    remaining = max(0, (row["next_attempt_at"] or 0) - now)

    return jsonify({
        "ok": True,
        "status": row["status"],
        "refusal_reason": row["refusal_reason"],
        "refusal_count": row["refusal_count"],
        "remaining_seconds": remaining,
    })


@app.route("/api/whitelist/submit", methods=["POST"])
@require_auth
def whitelist_submit():
    data = request.get_json(force=True) or {}
    answers = data.get("answers", {})
    user_id = g.current_user["id"]
    pseudo = g.current_user["pseudo"]

    if not isinstance(answers, dict) or not answers:
        return jsonify({"ok": False, "message": "Réponses manquantes."}), 400

    db = get_db()
    last = db.execute(
        "SELECT * FROM applications WHERE player_id = ? ORDER BY created_at DESC LIMIT 1",
        (user_id,),
    ).fetchone()

    now = int(time.time())

    if last is not None:
        if last["status"] == "pending":
            return jsonify({"ok": False, "message": "Une candidature est déjà en attente."}), 400
        if last["status"] == "accepted":
            return jsonify({"ok": False, "message": "Tu es déjà accepté."}), 400
        if last["next_attempt_at"] and now < last["next_attempt_at"]:
            return jsonify({"ok": False, "message": "Le délai avant nouvelle candidature n'est pas écoulé."}), 400

    refusal_count = last["refusal_count"] if last is not None else 0
    app_id = secrets.token_hex(8)

    db.execute(
        """INSERT INTO applications
           (id, player_id, pseudo, answers_json, status, refusal_count, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)""",
        (app_id, user_id, pseudo, json.dumps(answers, ensure_ascii=False), refusal_count, now, now),
    )
    db.commit()

    return jsonify({"ok": True, "application_id": app_id})


# ==================== Routes joueur : Tickets ====================

@app.route("/api/tickets", methods=["GET"])
@require_auth
def list_tickets():
    user_id = g.current_user["id"]
    db = get_db()
    rows = db.execute(
        "SELECT * FROM tickets WHERE player_id = ? ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()

    tickets = [dict(r) for r in rows]
    return jsonify({"ok": True, "tickets": tickets})


@app.route("/api/tickets", methods=["POST"])
@require_auth
def create_ticket():
    data = request.get_json(force=True) or {}
    category = data.get("category", "Autre").strip()
    subject = data.get("subject", "").strip()
    message = data.get("message", "").strip()
    user_id = g.current_user["id"]
    pseudo = g.current_user["pseudo"]

    if not subject or not message:
        return jsonify({"ok": False, "message": "Champs requis manquants."}), 400

    db = get_db()
    now = int(time.time())
    ticket_id = secrets.token_hex(8)

    db.execute(
        """INSERT INTO tickets
           (id, player_id, pseudo, category, subject, message, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)""",
        (ticket_id, user_id, pseudo, category, subject, message, now, now),
    )
    db.commit()

    return jsonify({"ok": True, "ticket_id": ticket_id})


# ==================== Logique interne admin (réutilisée par les 2 jeux de routes) ====================

def _list_applications(status_filter):
    db = get_db()
    if status_filter == "all":
        rows = db.execute("SELECT * FROM applications ORDER BY created_at DESC").fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM applications WHERE status = ? ORDER BY created_at DESC",
            (status_filter,),
        ).fetchall()
    return [dict(r) for r in rows]


def _accept_application(app_id):
    db = get_db()
    now = int(time.time())
    db.execute(
        "UPDATE applications SET status = 'accepted', updated_at = ? WHERE id = ?",
        (now, app_id),
    )
    db.commit()


def _refuse_application(app_id, reason, cooldown_hours=None):
    db = get_db()
    row = db.execute("SELECT * FROM applications WHERE id = ?", (app_id,)).fetchone()
    if row is None:
        return False

    new_count = row["refusal_count"] + 1
    if cooldown_hours is None:
        cooldown_hours = 168 if new_count >= 5 else 24

    now = int(time.time())
    next_attempt = now + int(cooldown_hours) * 3600

    db.execute(
        """UPDATE applications
           SET status = 'refused', refusal_reason = ?, refusal_count = ?,
               next_attempt_at = ?, updated_at = ?
           WHERE id = ?""",
        (reason, new_count, next_attempt, now, app_id),
    )
    db.commit()
    return True


def _list_tickets(status_filter):
    db = get_db()
    if status_filter == "all":
        rows = db.execute("SELECT * FROM tickets ORDER BY created_at DESC").fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM tickets WHERE status = ? ORDER BY created_at DESC",
            (status_filter,),
        ).fetchall()
    return [dict(r) for r in rows]


def _close_ticket(ticket_id):
    db = get_db()
    now = int(time.time())
    db.execute(
        "UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?",
        (now, ticket_id),
    )
    db.commit()


# ==================== Panel staff par token statique (page /panel) ====================

@app.route("/api/staff/applications", methods=["GET"])
@require_staff
def staff_list_applications():
    return jsonify({"ok": True, "applications": _list_applications(request.args.get("status", "pending"))})


@app.route("/api/staff/applications/<app_id>/accept", methods=["POST"])
@require_staff
def staff_accept(app_id):
    _accept_application(app_id)
    return jsonify({"ok": True})


@app.route("/api/staff/applications/<app_id>/refuse", methods=["POST"])
@require_staff
def staff_refuse(app_id):
    data = request.get_json(force=True) or {}
    reason = data.get("reason", "Candidature refusée.").strip()
    cooldown_hours = data.get("cooldown_hours")
    ok = _refuse_application(app_id, reason, cooldown_hours)
    if not ok:
        return jsonify({"ok": False, "message": "Candidature introuvable."}), 404
    return jsonify({"ok": True})


@app.route("/api/staff/tickets", methods=["GET"])
@require_staff
def staff_list_tickets():
    return jsonify({"ok": True, "tickets": _list_tickets(request.args.get("status", "open"))})


@app.route("/api/staff/tickets/<ticket_id>/close", methods=["POST"])
@require_staff
def staff_close_ticket(ticket_id):
    _close_ticket(ticket_id)
    return jsonify({"ok": True})


# ==================== Admin via session (utilisé par le launcher) ====================

@app.route("/api/admin/applications", methods=["GET"])
@require_admin
def admin_list_applications():
    return jsonify({"ok": True, "applications": _list_applications(request.args.get("status", "pending"))})


@app.route("/api/admin/applications/<app_id>/accept", methods=["POST"])
@require_admin
def admin_accept(app_id):
    _accept_application(app_id)
    return jsonify({"ok": True})


@app.route("/api/admin/applications/<app_id>/refuse", methods=["POST"])
@require_admin
def admin_refuse(app_id):
    data = request.get_json(force=True) or {}
    reason = data.get("reason", "Candidature refusée.").strip()
    cooldown_hours = data.get("cooldown_hours")
    ok = _refuse_application(app_id, reason, cooldown_hours)
    if not ok:
        return jsonify({"ok": False, "message": "Candidature introuvable."}), 404
    return jsonify({"ok": True})


@app.route("/api/admin/tickets", methods=["GET"])
@require_admin
def admin_list_tickets():
    return jsonify({"ok": True, "tickets": _list_tickets(request.args.get("status", "open"))})


@app.route("/api/admin/tickets/<ticket_id>/close", methods=["POST"])
@require_admin
def admin_close_ticket(ticket_id):
    _close_ticket(ticket_id)
    return jsonify({"ok": True})


# ==================== Mini panel web (HTML simple, sans front séparé) ====================

PANEL_HTML = """
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Panel Staff</title>
<style>
  body { font-family: system-ui, sans-serif; background: #0a0c11; color: #eef1f6; padding: 24px; }
  h1 { font-size: 20px; margin-bottom: 4px; }
  .hint { color: #8a93a6; font-size: 13px; margin-bottom: 20px; }
  input[type=password] { padding: 8px 12px; border-radius: 8px; border: 1px solid #232938; background: #161a24; color: #eef1f6; margin-bottom: 16px; width: 280px; }
  button { padding: 8px 14px; border-radius: 8px; border: none; background: #5b8cff; color: #fff; cursor: pointer; font-weight: 600; margin-right: 6px; }
  button.danger { background: #ff5b5b; }
  .card { background: #161a24; border: 1px solid #232938; border-radius: 12px; padding: 16px; margin-bottom: 12px; }
  .card h3 { margin-bottom: 8px; }
  .qa { font-size: 13px; color: #8a93a6; margin-bottom: 6px; }
  .qa b { color: #eef1f6; }
  textarea { width: 100%; min-height: 60px; background: #11141c; border: 1px solid #232938; border-radius: 8px; color: #eef1f6; padding: 8px; margin: 8px 0; }
</style>
</head>
<body>
  <h1>Panel Staff — Whitelist</h1>
  <p class="hint">Entre le token staff (défini côté serveur via STAFF_TOKEN) pour charger les candidatures.</p>
  <input type="password" id="token" placeholder="Token staff">
  <button onclick="load()">Charger les candidatures en attente</button>
  <div id="list"></div>

<script>
async function load() {
  const token = document.getElementById('token').value;
  const res = await fetch('/api/staff/applications?status=pending', { headers: { 'X-Staff-Token': token } });
  const data = await res.json();
  const list = document.getElementById('list');
  list.innerHTML = '';
  if (!data.ok) { list.innerHTML = '<p>Non autorisé.</p>'; return; }

  data.applications.forEach(app => {
    const answers = JSON.parse(app.answers_json);
    const qaHtml = Object.entries(answers).map(([k, v]) => `<div class="qa"><b>${k}</b> : ${v}</div>`).join('');
    const div = document.createElement('div');
    div.className = 'card';
    div.innerHTML = `
      <h3>${app.pseudo} <small style="color:#5b6478">(${app.player_id})</small></h3>
      ${qaHtml}
      <textarea id="reason-${app.id}" placeholder="Raison du refus (si refus)"></textarea>
      <button onclick="accept('${app.id}', '${token}')">Accepter</button>
      <button class="danger" onclick="refuse('${app.id}', '${token}')">Refuser</button>
    `;
    list.appendChild(div);
  });
}

async function accept(id, token) {
  await fetch(`/api/staff/applications/${id}/accept`, { method: 'POST', headers: { 'X-Staff-Token': token } });
  load();
}

async function refuse(id, token) {
  const reason = document.getElementById(`reason-${id}`).value || 'Candidature refusée.';
  await fetch(`/api/staff/applications/${id}/refuse`, {
    method: 'POST',
    headers: { 'X-Staff-Token': token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason })
  });
  load();
}
</script>
</body>
</html>
"""


@app.route("/panel")
def panel():
    return render_template_string(PANEL_HTML)


@app.route("/")
def health():
    return jsonify({"ok": True, "service": "launcher-api"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
