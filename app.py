import html
import os
import secrets
import sqlite3
import smtplib
from datetime import datetime
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from hashlib import pbkdf2_hmac

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "assets.db")
EMAIL_LOG = os.path.join(BASE_DIR, "sent_emails.log")
BARCODE_DIR = os.path.join(BASE_DIR, "barcodes")
os.makedirs(BARCODE_DIR, exist_ok=True)

SESSIONS = {}


def db_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now():
    return datetime.utcnow().isoformat()


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = pbkdf2_hmac("sha256", password.encode(), salt, 120000)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password, stored):
    salt_hex, hash_hex = stored.split(":", 1)
    digest = pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 120000)
    return digest.hex() == hash_hex


def init_db():
    with db_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','user')),
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_tag TEXT NOT NULL UNIQUE,
                make TEXT NOT NULL,
                model TEXT NOT NULL,
                serial_number TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL CHECK(status IN ('available','assigned','nonworking')) DEFAULT 'available',
                assigned_to INTEGER,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        exists = conn.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
        if not exists:
            conn.execute(
                "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                ("System Admin", "admin@example.com", hash_password("admin123"), "admin", now()),
            )


def log_audit(action, details, actor_id=None):
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO audits(actor_id, action, details, created_at) VALUES(?,?,?,?)",
            (actor_id, action, details, now()),
        )


def send_assignment_email(to_email, user_name, asset):
    subject = f"Asset Assigned: {asset['asset_tag']}"
    body = (
        f"Hello {user_name},\n\n"
        f"Asset assigned to you:\n"
        f"Tag: {asset['asset_tag']}\nMake: {asset['make']}\nModel: {asset['model']}\nS/N: {asset['serial_number']}\n"
    )

    host = os.environ.get("SMTP_HOST")
    if not host:
        with open(EMAIL_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{now()}] TO={to_email}\nSUBJECT={subject}\n{body}\n\n")
        return "logged"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("SMTP_FROM", "assets-tool@example.com")
    msg["To"] = to_email
    msg.set_content(body)

    port = int(os.environ.get("SMTP_PORT", "25"))
    user = os.environ.get("SMTP_USER")
    pwd = os.environ.get("SMTP_PASS")
    with smtplib.SMTP(host, port, timeout=10) as server:
        if user and pwd:
            server.starttls()
            server.login(user, pwd)
        server.send_message(msg)
    return "sent"


def generate_barcode_svg(asset):
    value = f"{asset['asset_tag']}-{asset['serial_number']}"
    bits = "".join(f"{ord(c):08b}" for c in value)
    x = 10
    bars = []
    for bit in bits:
        width = 2 if bit == "1" else 1
        if bit == "1":
            bars.append(f'<rect x="{x}" y="10" width="{width}" height="80" fill="black"/>')
        x += width
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="520" height="170">
<rect width="100%" height="100%" fill="white"/>
<text x="10" y="112" font-size="14">Make: {html.escape(asset['make'])}</text>
<text x="10" y="130" font-size="14">Model: {html.escape(asset['model'])}</text>
<text x="10" y="148" font-size="14">S/N: {html.escape(asset['serial_number'])}</text>
{''.join(bars)}
<text x="10" y="100" font-size="12">{html.escape(value)}</text>
</svg>'''
    file_name = f"asset_{asset['id']}.svg"
    out = os.path.join(BARCODE_DIR, file_name)
    with open(out, "w", encoding="utf-8") as f:
        f.write(svg)
    return file_name


def page(title, body, user=None):
    nav = ""
    if user:
        links = ['<a href="/dashboard">Dashboard</a>', '<a href="/logout">Logout</a>']
        if user["role"] == "admin":
            links = [
                '<a href="/dashboard">Dashboard</a>',
                '<a href="/admin/users">Users</a>',
                '<a href="/admin/assets">Assets</a>',
                '<a href="/admin/audit">Audit</a>',
                '<a href="/logout">Logout</a>',
            ]
        nav = "<nav>" + " | ".join(links) + "</nav>"
    return f"""<!doctype html><html><head><title>{title}</title>
    <style>body{{font-family:Arial;margin:20px}}table,td,th{{border:1px solid #ccc;border-collapse:collapse;padding:6px}}input,select,button{{margin:2px}}</style>
    </head><body><h1>Asset Management Tool</h1>{nav}{body}</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def current_user(self):
        raw = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie(raw)
        sid = c.get("sid")
        if not sid:
            return None
        sess = SESSIONS.get(sid.value)
        if not sess:
            return None
        with db_conn() as conn:
            return conn.execute("SELECT * FROM users WHERE id=? AND active=1", (sess["user_id"],)).fetchone()

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def respond(self, html_body, code=200, content_type="text/html; charset=utf-8"):
        data = html_body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def parse_post(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode()
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def need_login(self):
        u = self.current_user()
        if not u:
            self.redirect("/login")
            return None
        return u

    def need_admin(self):
        u = self.need_login()
        if not u:
            return None
        if u["role"] != "admin":
            self.respond(page("Denied", "<p>Admin access required.</p>", u), 403)
            return None
        return u

    def do_GET(self):
        p = urlparse(self.path)
        path = p.path
        user = self.current_user()

        if path == "/":
            return self.redirect("/dashboard" if user else "/login")

        if path == "/login":
            body = """<h2>Login</h2><p>Default admin: admin@example.com / admin123</p>
            <form method='post' action='/login'><input name='email' type='email' placeholder='Email' required>
            <input name='password' type='password' placeholder='Password' required><button>Login</button></form>"""
            return self.respond(page("Login", body))

        if path == "/logout":
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            sid = c.get("sid")
            if sid and sid.value in SESSIONS:
                del SESSIONS[sid.value]
            self.send_response(302)
            self.send_header("Set-Cookie", "sid=; Max-Age=0; Path=/")
            self.send_header("Location", "/login")
            self.end_headers()
            return

        if path.startswith("/barcodes/"):
            fname = os.path.basename(path)
            fpath = os.path.join(BARCODE_DIR, fname)
            if not os.path.exists(fpath):
                return self.respond("Not found", 404, "text/plain")
            with open(fpath, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/dashboard":
            u = self.need_login()
            if not u:
                return
            with db_conn() as conn:
                if u["role"] == "admin":
                    stats = {
                        "users": conn.execute("SELECT COUNT(*) c FROM users WHERE active=1").fetchone()["c"],
                        "assets": conn.execute("SELECT COUNT(*) c FROM assets").fetchone()["c"],
                        "assigned": conn.execute("SELECT COUNT(*) c FROM assets WHERE status='assigned'").fetchone()["c"],
                        "nonworking": conn.execute("SELECT COUNT(*) c FROM assets WHERE status='nonworking'").fetchone()["c"],
                    }
                    body = f"<h2>Admin Dashboard</h2><p>Users: {stats['users']} | Assets: {stats['assets']} | Assigned: {stats['assigned']} | Nonworking: {stats['nonworking']}</p>"
                else:
                    cnt = conn.execute("SELECT COUNT(*) c FROM assets WHERE assigned_to=? AND status='assigned'", (u["id"],)).fetchone()["c"]
                    body = f"<h2>User Dashboard</h2><p>Hello {html.escape(u['name'])}.</p><h3>Assets assigned to your name: {cnt}</h3><p>No other user data is shown.</p>"
            return self.respond(page("Dashboard", body, u))

        if path == "/admin/users":
            u = self.need_admin()
            if not u:
                return
            with db_conn() as conn:
                users = conn.execute("SELECT id,name,email,role,active FROM users ORDER BY id DESC").fetchall()
            rows = "".join(
                f"<tr><td>{r['id']}</td><td>{html.escape(r['name'])}</td><td>{html.escape(r['email'])}</td><td>{r['role']}</td><td>{r['active']}</td>"
                + (f"<td><form method='post' action='/admin/users/deactivate'><input type='hidden' name='id' value='{r['id']}'><button>Deactivate</button></form></td>" if r["active"] and r["id"] != u["id"] else "<td>-</td>")
                + "</tr>"
                for r in users
            )
            body = f"""
            <h2>Users</h2>
            <form method='post' action='/admin/users/create'>
            <input name='name' placeholder='Name' required>
            <input name='email' type='email' placeholder='Email' required>
            <input name='password' type='password' placeholder='Password' required>
            <select name='role'><option value='user'>user</option><option value='admin'>admin</option></select>
            <button>Add User</button></form>
            <table><tr><th>ID</th><th>Name</th><th>Email</th><th>Role</th><th>Active</th><th>Action</th></tr>{rows}</table>
            """
            return self.respond(page("Users", body, u))

        if path == "/admin/assets":
            u = self.need_admin()
            if not u:
                return
            with db_conn() as conn:
                assets = conn.execute("SELECT a.*,u.name uname FROM assets a LEFT JOIN users u ON a.assigned_to=u.id ORDER BY a.id DESC").fetchall()
                users = conn.execute("SELECT id,name FROM users WHERE role='user' AND active=1 ORDER BY name").fetchall()
            opts = "".join([f"<option value='{x['id']}'>{html.escape(x['name'])}</option>" for x in users])
            rows = ""
            for a in assets:
                rows += f"<tr><td>{html.escape(a['asset_tag'])}</td><td>{html.escape(a['make'])}</td><td>{html.escape(a['model'])}</td><td>{html.escape(a['serial_number'])}</td><td>{a['status']}</td><td>{html.escape(a['uname'] or '-')}</td><td>"
                rows += f"<form method='post' action='/admin/assets/assign'><input type='hidden' name='asset_id' value='{a['id']}'><select name='user_id' required><option value=''>Assign..</option>{opts}</select><button>Assign</button></form>"
                rows += f"<form method='post' action='/admin/assets/nonworking'><input type='hidden' name='asset_id' value='{a['id']}'><button>Mark Nonworking</button></form>"
                rows += f"<form method='post' action='/admin/assets/delete'><input type='hidden' name='asset_id' value='{a['id']}'><button>Delete</button></form>"
                rows += f"<a href='/admin/assets/barcode?id={a['id']}'>Barcode Sticker</a></td></tr>"
            body = f"""
            <h2>Assets</h2>
            <form method='post' action='/admin/assets/create'>
            <input name='asset_tag' placeholder='Asset Tag' required>
            <input name='make' placeholder='Make' required>
            <input name='model' placeholder='Model' required>
            <input name='serial_number' placeholder='Serial Number' required>
            <button>Add Asset</button></form>
            <table><tr><th>Tag</th><th>Make</th><th>Model</th><th>S/N</th><th>Status</th><th>Assigned To</th><th>Actions</th></tr>{rows}</table>
            """
            return self.respond(page("Assets", body, u))

        if path == "/admin/assets/barcode":
            u = self.need_admin()
            if not u:
                return
            q = parse_qs(p.query)
            aid = int(q.get("id", ["0"])[0])
            with db_conn() as conn:
                asset = conn.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
            if not asset:
                return self.respond(page("Not found", "<p>Asset not found.</p>", u), 404)
            file_name = generate_barcode_svg(asset)
            body = f"<h2>Barcode Sticker</h2><p>Make: {html.escape(asset['make'])}<br>Model: {html.escape(asset['model'])}<br>S/N: {html.escape(asset['serial_number'])}</p><img src='/barcodes/{file_name}' alt='barcode'>"
            log_audit("generate_barcode", f"Generated barcode for {asset['asset_tag']}", u["id"])
            return self.respond(page("Barcode", body, u))

        if path == "/admin/audit":
            u = self.need_admin()
            if not u:
                return
            with db_conn() as conn:
                rows = conn.execute("SELECT a.*,u.email actor FROM audits a LEFT JOIN users u ON a.actor_id=u.id ORDER BY a.id DESC LIMIT 500").fetchall()
            table_rows = "".join([f"<tr><td>{r['created_at']}</td><td>{html.escape(r['actor'] or 'system')}</td><td>{html.escape(r['action'])}</td><td>{html.escape(r['details'])}</td></tr>" for r in rows])
            body = f"<h2>Audit</h2><table><tr><th>When</th><th>Actor</th><th>Action</th><th>Details</th></tr>{table_rows}</table>"
            return self.respond(page("Audit", body, u))

        self.respond("Not found", 404, "text/plain")

    def do_POST(self):
        p = urlparse(self.path)
        path = p.path
        data = self.parse_post()

        if path == "/login":
            email = data.get("email", "").strip()
            password = data.get("password", "")
            with db_conn() as conn:
                user = conn.execute("SELECT * FROM users WHERE email=? AND active=1", (email,)).fetchone()
            if user and verify_password(password, user["password_hash"]):
                sid = secrets.token_urlsafe(24)
                SESSIONS[sid] = {"user_id": user["id"]}
                log_audit("login", f"{email} logged in", user["id"])
                self.send_response(302)
                self.send_header("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")
                self.send_header("Location", "/dashboard")
                self.end_headers()
                return
            return self.respond(page("Login", "<p>Invalid credentials.</p><a href='/login'>Back</a>"), 401)

        admin = self.need_admin()
        if not admin:
            return

        try:
            if path == "/admin/users/create":
                with db_conn() as conn:
                    conn.execute(
                        "INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                        (data["name"], data["email"], hash_password(data["password"]), data.get("role", "user"), now()),
                    )
                log_audit("create_user", f"Created user {data['email']}", admin["id"])

            elif path == "/admin/users/deactivate":
                uid = int(data["id"])
                with db_conn() as conn:
                    u = conn.execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()
                    conn.execute("UPDATE users SET active=0 WHERE id=?", (uid,))
                    conn.execute("UPDATE assets SET assigned_to=NULL,status='available' WHERE assigned_to=?", (uid,))
                log_audit("deactivate_user", f"Deactivated {u['email'] if u else uid}", admin["id"])

            elif path == "/admin/assets/create":
                with db_conn() as conn:
                    conn.execute(
                        "INSERT INTO assets(asset_tag,make,model,serial_number,status,created_at) VALUES(?,?,?,?, 'available',?)",
                        (data["asset_tag"], data["make"], data["model"], data["serial_number"], now()),
                    )
                log_audit("create_asset", f"Added asset {data['asset_tag']}", admin["id"])

            elif path == "/admin/assets/assign":
                aid = int(data["asset_id"])
                uid = int(data["user_id"])
                asset = None
                user = None
                with db_conn() as conn:
                    asset = conn.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
                    user = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
                    if asset and user and asset["status"] != "nonworking":
                        conn.execute("UPDATE assets SET assigned_to=?,status='assigned' WHERE id=?", (uid, aid))
                if asset and user and asset["status"] != "nonworking":
                    delivery = send_assignment_email(user["email"], user["name"], asset)
                    log_audit("assign_asset", f"Assigned {asset['asset_tag']} to {user['email']} (email {delivery})", admin["id"])

            elif path == "/admin/assets/nonworking":
                aid = int(data["asset_id"])
                with db_conn() as conn:
                    asset = conn.execute("SELECT asset_tag FROM assets WHERE id=?", (aid,)).fetchone()
                    conn.execute("UPDATE assets SET status='nonworking',assigned_to=NULL WHERE id=?", (aid,))
                log_audit("mark_nonworking", f"Marked {asset['asset_tag'] if asset else aid} nonworking", admin["id"])

            elif path == "/admin/assets/delete":
                aid = int(data["asset_id"])
                with db_conn() as conn:
                    asset = conn.execute("SELECT asset_tag FROM assets WHERE id=?", (aid,)).fetchone()
                    conn.execute("DELETE FROM assets WHERE id=?", (aid,))
                log_audit("delete_asset", f"Deleted {asset['asset_tag'] if asset else aid}", admin["id"])
        except Exception as exc:
            log_audit("error", f"{path} failed: {exc}", admin["id"])

        if path.startswith("/admin/users"):
            return self.redirect("/admin/users")
        return self.redirect("/admin/assets")


if __name__ == "__main__":
    init_db()
    print("Running on http://0.0.0.0:5000")
    HTTPServer(("0.0.0.0", 5000), Handler).serve_forever()
