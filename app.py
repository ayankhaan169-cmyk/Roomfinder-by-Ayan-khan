import os, sqlite3
from functools import wraps
from flask import Flask, request, jsonify, session, render_template, g
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "roomfinder.db")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deployment")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'student',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS listings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        type TEXT NOT NULL,
        city TEXT NOT NULL,
        area TEXT NOT NULL,
        rent INTEGER NOT NULL,
        suitable_for TEXT DEFAULT 'Anyone',
        sharing TEXT DEFAULT 'Single',
        facilities TEXT DEFAULT '',
        description TEXT DEFAULT '',
        phone TEXT DEFAULT '',
        latitude REAL,
        longitude REAL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS bookings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        listing_id INTEGER NOT NULL,
        student_id INTEGER NOT NULL,
        message TEXT DEFAULT '',
        status TEXT DEFAULT 'Pending',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(listing_id) REFERENCES listings(id),
        FOREIGN KEY(student_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        listing_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
        comment TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(listing_id, user_id),
        FOREIGN KEY(listing_id) REFERENCES listings(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        listing_id INTEGER NOT NULL,
        sender_id INTEGER NOT NULL,
        receiver_id INTEGER NOT NULL,
        body TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(listing_id) REFERENCES listings(id),
        FOREIGN KEY(sender_id) REFERENCES users(id),
        FOREIGN KEY(receiver_id) REFERENCES users(id)
    );
    """)
    # Optional first admin account. Change these values before real deployment.
    admin_email = os.environ.get("ADMIN_EMAIL", "admin@roomfinder.local")
    admin_password = os.environ.get("ADMIN_PASSWORD", "Admin123!")
    row = conn.execute("SELECT id FROM users WHERE email=?", (admin_email,)).fetchone()
    if not row:
        conn.execute(
            "INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
            ("RoomFinder Admin", admin_email, generate_password_hash(admin_password), "admin")
        )
    conn.commit()
    conn.close()

def current_user():
    if not session.get("user_id"):
        return None
    return db().execute("SELECT id,name,email,role FROM users WHERE id=?", (session["user_id"],)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return jsonify(error="Please log in first."), 401
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify(error="Please log in first."), 401
            if user["role"] not in roles:
                return jsonify(error="You do not have permission for this action."), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator

def listing_json(row):
    d = dict(row)
    d["facilities"] = [x for x in (d.get("facilities") or "").split(",") if x]
    return d

@app.route("/")
def home():
    return render_template("index.html")

@app.get("/api/me")
def me():
    u = current_user()
    return jsonify(user=dict(u) if u else None)

@app.post("/api/register")
def register():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = data.get("role", "student")
    if role not in ("student", "owner"):
        return jsonify(error="Choose student or owner."), 400
    if not name or "@" not in email or len(password) < 8:
        return jsonify(error="Enter your name, valid email and password (at least 8 characters)."), 400
    try:
        cur = db().execute(
            "INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
            (name, email, generate_password_hash(password), role)
        )
        db().commit()
        session["user_id"] = cur.lastrowid
        return jsonify(ok=True)
    except sqlite3.IntegrityError:
        return jsonify(error="This email is already registered."), 409

@app.post("/api/login")
def login():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip().lower()
    user = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not user or not check_password_hash(user["password"], data.get("password") or ""):
        return jsonify(error="Email or password is incorrect."), 401
    session["user_id"] = user["id"]
    return jsonify(ok=True)

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@app.get("/api/listings")
def get_listings():
    rows = db().execute("""
      SELECT l.*, u.name AS owner_name,
      COALESCE((SELECT ROUND(AVG(rating),1) FROM reviews r WHERE r.listing_id=l.id),0) AS avg_rating,
      (SELECT COUNT(*) FROM reviews r WHERE r.listing_id=l.id) AS review_count
      FROM listings l JOIN users u ON u.id=l.owner_id ORDER BY l.id DESC
    """).fetchall()
    return jsonify(listings=[listing_json(r) for r in rows])

@app.post("/api/listings")
@role_required("owner", "admin")
def create_listing():
    d = request.get_json(force=True)
    required = ["title", "type", "city", "area", "rent"]
    if any(not str(d.get(k, "")).strip() for k in required):
        return jsonify(error="Please fill all required listing fields."), 400
    try:
        rent = int(d["rent"])
        if rent < 500: raise ValueError()
    except ValueError:
        return jsonify(error="Rent must be at least ₹500."), 400
    cur = db().execute("""INSERT INTO listings
      (owner_id,title,type,city,area,rent,suitable_for,sharing,facilities,description,phone,latitude,longitude)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
      (session["user_id"], d["title"].strip(), d["type"], d["city"].strip(), d["area"].strip(),
       rent, d.get("suitable_for","Anyone"), d.get("sharing","Single"),
       ",".join(d.get("facilities",[])), d.get("description","").strip(),
       d.get("phone","").strip(), d.get("latitude"), d.get("longitude")))
    db().commit()
    return jsonify(ok=True, id=cur.lastrowid)

@app.delete("/api/listings/<int:listing_id>")
@login_required
def delete_listing(listing_id):
    user = current_user()
    listing = db().execute("SELECT owner_id FROM listings WHERE id=?", (listing_id,)).fetchone()
    if not listing: return jsonify(error="Listing not found."), 404
    if user["role"] != "admin" and listing["owner_id"] != user["id"]:
        return jsonify(error="Only the owner or admin can delete this listing."), 403
    db().execute("DELETE FROM listings WHERE id=?", (listing_id,))
    db().commit()
    return jsonify(ok=True)

@app.post("/api/bookings")
@role_required("student")
def book_room():
    d = request.get_json(force=True)
    listing_id = d.get("listing_id")
    listing = db().execute("SELECT owner_id FROM listings WHERE id=?", (listing_id,)).fetchone()
    if not listing: return jsonify(error="Listing not found."), 404
    if listing["owner_id"] == session["user_id"]:
        return jsonify(error="You cannot book your own listing."), 400
    db().execute("INSERT INTO bookings(listing_id,student_id,message) VALUES(?,?,?)",
                 (listing_id, session["user_id"], (d.get("message") or "")[:500]))
    db().commit()
    return jsonify(ok=True)

@app.get("/api/bookings")
@login_required
def bookings():
    u = current_user()
    if u["role"] == "owner":
        rows = db().execute("""SELECT b.*,l.title,u.name AS student_name,u.email AS student_email
          FROM bookings b JOIN listings l ON l.id=b.listing_id JOIN users u ON u.id=b.student_id
          WHERE l.owner_id=? ORDER BY b.id DESC""", (u["id"],)).fetchall()
    else:
        rows = db().execute("""SELECT b.*,l.title,l.city,l.area,u.name AS owner_name
          FROM bookings b JOIN listings l ON l.id=b.listing_id JOIN users u ON u.id=l.owner_id
          WHERE b.student_id=? ORDER BY b.id DESC""", (u["id"],)).fetchall()
    return jsonify(bookings=[dict(r) for r in rows])

@app.patch("/api/bookings/<int:booking_id>")
@role_required("owner", "admin")
def update_booking(booking_id):
    d = request.get_json(force=True)
    status = d.get("status")
    if status not in ("Accepted", "Rejected", "Completed"):
        return jsonify(error="Invalid booking status."), 400
    row = db().execute("""SELECT l.owner_id FROM bookings b JOIN listings l ON l.id=b.listing_id
                          WHERE b.id=?""", (booking_id,)).fetchone()
    if not row: return jsonify(error="Booking not found."), 404
    u = current_user()
    if u["role"] != "admin" and row["owner_id"] != u["id"]:
        return jsonify(error="Not your booking."), 403
    db().execute("UPDATE bookings SET status=? WHERE id=?", (status, booking_id))
    db().commit()
    return jsonify(ok=True)

@app.get("/api/reviews/<int:listing_id>")
def get_reviews(listing_id):
    rows = db().execute("""SELECT r.*,u.name FROM reviews r JOIN users u ON u.id=r.user_id
                           WHERE listing_id=? ORDER BY r.id DESC""", (listing_id,)).fetchall()
    return jsonify(reviews=[dict(r) for r in rows])

@app.post("/api/reviews")
@role_required("student")
def add_review():
    d = request.get_json(force=True)
    try:
        rating = int(d.get("rating"))
        if rating < 1 or rating > 5: raise ValueError()
    except (ValueError, TypeError):
        return jsonify(error="Rating must be between 1 and 5."), 400
    try:
        db().execute("INSERT INTO reviews(listing_id,user_id,rating,comment) VALUES(?,?,?,?)",
                     (d.get("listing_id"), session["user_id"], rating, (d.get("comment") or "")[:500]))
        db().commit()
        return jsonify(ok=True)
    except sqlite3.IntegrityError:
        return jsonify(error="You have already reviewed this listing, or it does not exist."), 409

@app.get("/api/messages/<int:listing_id>/<int:other_user_id>")
@login_required
def get_messages(listing_id, other_user_id):
    uid = session["user_id"]
    rows = db().execute("""SELECT m.*,u.name AS sender_name FROM messages m
      JOIN users u ON u.id=m.sender_id
      WHERE m.listing_id=? AND ((m.sender_id=? AND m.receiver_id=?) OR (m.sender_id=? AND m.receiver_id=?))
      ORDER BY m.id ASC""", (listing_id, uid, other_user_id, other_user_id, uid)).fetchall()
    return jsonify(messages=[dict(r) for r in rows])

@app.post("/api/messages")
@login_required
def send_message():
    d = request.get_json(force=True)
    listing_id = d.get("listing_id")
    receiver_id = d.get("receiver_id")
    body = (d.get("body") or "").strip()
    listing = db().execute("SELECT owner_id FROM listings WHERE id=?", (listing_id,)).fetchone()
    if not listing or not body: return jsonify(error="Message or listing is missing."), 400
    uid = session["user_id"]
    if uid not in (listing["owner_id"], receiver_id):
        return jsonify(error="You are not part of this conversation."), 403
    if receiver_id != listing["owner_id"] and uid != listing["owner_id"]:
        return jsonify(error="Invalid receiver."), 400
    db().execute("INSERT INTO messages(listing_id,sender_id,receiver_id,body) VALUES(?,?,?,?)",
                 (listing_id, uid, receiver_id, body[:1000]))
    db().commit()
    return jsonify(ok=True)

@app.get("/api/admin")
@role_required("admin")
def admin_data():
    conn = db()
    users = conn.execute("SELECT id,name,email,role,created_at FROM users ORDER BY id DESC").fetchall()
    listings = conn.execute("""SELECT l.id,l.title,l.city,l.rent,u.name AS owner_name
      FROM listings l JOIN users u ON u.id=l.owner_id ORDER BY l.id DESC""").fetchall()
    return jsonify(users=[dict(x) for x in users], listings=[dict(x) for x in listings])

if __name__ == "__main__":
    init_db()
    app.run(debug=True)