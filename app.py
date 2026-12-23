import csv
from datetime import datetime
from functools import wraps
import hashlib
import io
import math
import os
import random
import shutil
import sqlite3
import threading
import time
from flask import Flask, Response, jsonify, render_template, request

app = Flask(__name__)

DB_NAME = "inventory.db"
BACKUP_DIR = "backups"
CACHE_TTL_SECONDS = 5
_DASHBOARD_CACHE = {"timestamp": 0.0, "payload": None}
_DB_LOCK = threading.Lock()

LIVE_SIM_ENABLED = os.environ.get("LIVE_SIM_ENABLED", "1").strip().lower() in ("1", "true", "yes")
LIVE_SIM_INTERVAL = int(os.environ.get("LIVE_SIM_INTERVAL", "18"))
_SIM_STATE = {"enabled": LIVE_SIM_ENABLED, "last_action": None, "tick_count": 0}

DEFAULT_USERS = [
    ("admin", "admin123", "admin"),
    ("staff", "staff123", "staff"),
    ("prafull", "prafull123", "manager"),
]

DEFAULT_SUPPLIERS = [
    ("Ramesh Joshi", "9876543210", "ramesh.joshi@example.com", "Haldwani"),
    ("Suresh Rawat", "9876543211", "suresh.rawat@example.com", "Pithoragarh"),
    ("Mahesh Bisht", "9876543212", "mahesh.bisht@example.com", "Nainital"),
    ("Deepak Negi", "9876543213", "deepak.negi@example.com", "Rudrapur"),
    ("Kavita Pandey", "9876543214", "kavita.pandey@example.com", "Almora"),
    ("Vinod Bhatt", "9876543215", "vinod.bhatt@example.com", "Champawat"),
    ("Rajendra Mehra", "9876543216", "rajendra.mehra@example.com", "Kashipur"),
    ("Pooja Kandpal", "9876543217", "pooja.kandpal@example.com", "Bhimtal"),
    ("Harish Pant", "9876543218", "harish.pant@example.com", "Ranikhet"),
    ("Neha Bora", "9876543219", "neha.bora@example.com", "Lalkuan"),
]

SAMPLE_PRODUCTS = [
    ("Wireless Mouse", "WM001", "Electronics", 350.0, 599.0, 18, 5),
    ("USB-C Cable", "UC002", "Electronics", 120.0, 249.0, 4, 5),
    ("Mechanical Keyboard", "MK003", "Electronics", 1450.0, 2199.0, 12, 4),
    ("Gaming Headset", "GH004", "Electronics", 950.0, 1499.0, 9, 3),
    ("LED Desk Lamp", "DL005", "Electronics", 550.0, 899.0, 3, 4),
    ("Cotton T-Shirt", "CT006", "Clothing", 250.0, 499.0, 15, 5),
    ("Office Chair", "OC007", "Furniture", 3800.0, 5499.0, 6, 2),
    ("Notebook Pack", "NP008", "Stationery", 140.0, 220.0, 25, 8),
    ("Laptop Stand", "LS009", "Electronics", 600.0, 999.0, 7, 3),
    ("Webcam HD", "WH010", "Electronics", 850.0, 1399.0, 2, 4),
    ("Denim Jacket", "DJ011", "Clothing", 900.0, 1599.0, 5, 3),
    ("Desk Mat XL", "DM012", "Stationery", 220.0, 399.0, 14, 5),
    ("Monitor Arm", "MA013", "Furniture", 1600.0, 2499.0, 4, 2),
    ("Gel Pen Box", "GP014", "Stationery", 80.0, 150.0, 30, 10),
    ("Bluetooth Speaker", "BS015", "Electronics", 1100.0, 1799.0, 6, 3),
    ("Power Bank 20000mAh", "PB016", "Electronics", 1250.0, 1999.0, 3, 4),
    ("Hoodie Zip", "HZ017", "Clothing", 750.0, 1299.0, 10, 4),
    ("Ergonomic Footrest", "EF018", "Furniture", 680.0, 1099.0, 5, 2),
    ("Filing Tray Set", "FT019", "Stationery", 320.0, 549.0, 8, 3),
    ("HDMI Cable 4K", "HC020", "Electronics", 210.0, 399.0, 16, 5),
]


def get_db():
    conn = sqlite3.connect(DB_NAME, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def invalidate_cache():
    _DASHBOARD_CACHE["timestamp"] = 0.0
    _DASHBOARD_CACHE["payload"] = None


def hash_password(password: str, salt_hex: str | None = None) -> str:
    if salt_hex is None:
        salt = os.urandom(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100_000
    )
    return f"{salt_hex}:{digest.hex()}"


def verify_password(password: str, stored_value: str) -> bool:
    try:
        salt_hex, _ = stored_value.split(":", 1)
        return hash_password(password, salt_hex) == stored_value
    except ValueError:
        return False


def ensure_suppliers_seeded(cur):
    for name, phone, email, address in DEFAULT_SUPPLIERS:
        exists = cur.execute(
            "SELECT id FROM suppliers WHERE name = ?", (name,)
        ).fetchone()
        if not exists:
            cur.execute(
                "INSERT INTO suppliers (name, phone, email, address) VALUES (?, ?, ?, ?)",
                (name, phone, email, address),
            )


def ensure_users_table_and_seed(cur):
    cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'")
    row = cur.fetchone()
    if row is None:
        cur.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'staff', 'manager'))
            )
        """)
    elif "'manager'" not in (row["sql"] or ""):
        cur.execute("ALTER TABLE users RENAME TO users_old")
        cur.execute("""
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'staff', 'manager'))
            )
        """)
        cur.execute("""
            INSERT INTO users (id, username, password_hash, role)
            SELECT id, username, password_hash, role FROM users_old
        """)
        cur.execute("DROP TABLE users_old")

    for username, raw_pass, role in DEFAULT_USERS:
        exists = cur.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not exists:
            cur.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hash_password(raw_pass), role),
            )


def seed_initial_catalog_if_empty(cur, now_str):
    ensure_suppliers_seeded(cur)
    p_count = cur.execute("SELECT COUNT(*) AS c FROM products").fetchone()["c"]
    if p_count == 0:
        for name, sku, cat, buy_p, sell_p, qty, min_s in SAMPLE_PRODUCTS:
            cur.execute(
                """
                INSERT INTO products
                (name, sku, barcode, category, purchase_price, selling_price, quantity, min_stock)
                VALUES (?, ?, NULL, ?, ?, ?, ?, ?)
                """,
                (name, sku, cat, buy_p, sell_p, qty, min_s),
            )
            pid = cur.lastrowid
            cur.execute(
                """
                INSERT INTO stock_transactions
                (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                VALUES (?, ?, 'IN', ?, ?, 'Initial Stock', ?)
                """,
                (pid, sku, qty, qty, now_str),
            )


def ensure_schema():
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            ensure_users_table_and_seed(cur)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    sku TEXT UNIQUE NOT NULL,
                    barcode TEXT,
                    category TEXT NOT NULL,
                    purchase_price REAL NOT NULL,
                    selling_price REAL NOT NULL,
                    quantity INTEGER NOT NULL,
                    min_stock INTEGER NOT NULL
                )
            """)
            cur.execute("PRAGMA table_info(products)")
            cols = [info["name"] for info in cur.fetchall()]
            if "barcode" not in cols:
                cur.execute("ALTER TABLE products ADD COLUMN barcode TEXT")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS suppliers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    email TEXT,
                    address TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS purchases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    supplier_id INTEGER,
                    supplier_name TEXT NOT NULL,
                    product_id INTEGER,
                    product_name TEXT NOT NULL,
                    sku TEXT NOT NULL,
                    quantity_added INTEGER NOT NULL,
                    unit_cost REAL NOT NULL,
                    total_cost REAL NOT NULL,
                    purchase_date TEXT NOT NULL,
                    FOREIGN KEY (supplier_id) REFERENCES suppliers(id),
                    FOREIGN KEY (product_id) REFERENCES products(id)
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS sales (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id INTEGER,
                    product_name TEXT NOT NULL,
                    sku TEXT NOT NULL,
                    quantity_sold INTEGER NOT NULL,
                    unit_price REAL NOT NULL,
                    total_amount REAL NOT NULL,
                    sale_date TEXT NOT NULL,
                    FOREIGN KEY (product_id) REFERENCES products(id)
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS stock_transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_id INTEGER,
                    sku TEXT NOT NULL,
                    txn_type TEXT NOT NULL,
                    quantity_change INTEGER NOT NULL,
                    balance_after INTEGER NOT NULL,
                    note TEXT,
                    txn_date TEXT NOT NULL
                )
            """)

            seed_initial_catalog_if_empty(cur, now_str)
            conn.commit()
        finally:
            conn.close()


ensure_schema()


def run_live_simulation_step():
    now_str = datetime.now().strftime("%H:%M:%S")
    full_stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            seed_initial_catalog_if_empty(cur, full_stamp)
            products = cur.execute(
                "SELECT id, name, sku, purchase_price, selling_price, quantity, min_stock FROM products"
            ).fetchall()
            if not products:
                return

            prod = random.choice(products)
            action = "IN" if prod["quantity"] <= prod["min_stock"] else random.choice(["OUT", "OUT", "IN"])

            if action == "OUT" and prod["quantity"] > 1:
                qty = random.randint(1, min(3, int(prod["quantity"]) - 1))
                new_qty = int(prod["quantity"]) - qty
                total_amt = round(float(prod["selling_price"]) * qty, 2)
                cur.execute("UPDATE products SET quantity = ? WHERE id = ?", (new_qty, prod["id"]))
                cur.execute(
                    """
                    INSERT INTO sales
                    (product_id, product_name, sku, quantity_sold, unit_price, total_amount, sale_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (prod["id"], prod["name"], prod["sku"], qty, prod["selling_price"], total_amt, full_stamp),
                )
                cur.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                    VALUES (?, ?, 'OUT', ?, ?, 'Live Auto Sale', ?)
                    """,
                    (prod["id"], prod["sku"], -qty, new_qty, full_stamp),
                )
                _SIM_STATE["last_action"] = f"Live Sale: -{qty} {prod['sku']} ({now_str})"
            else:
                qty = random.randint(3, 8)
                new_qty = int(prod["quantity"]) + qty
                sup = cur.execute("SELECT id, name FROM suppliers ORDER BY RANDOM() LIMIT 1").fetchone()
                sup_id = sup["id"] if sup else None
                sup_name = sup["name"] if sup else "Direct Supplier"
                unit_cost = float(prod["purchase_price"])
                total_cost = round(qty * unit_cost, 2)
                cur.execute("UPDATE products SET quantity = ? WHERE id = ?", (new_qty, prod["id"]))
                cur.execute(
                    """
                    INSERT INTO purchases
                    (supplier_id, supplier_name, product_id, product_name, sku,
                     quantity_added, unit_cost, total_cost, purchase_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sup_id, sup_name, prod["id"], prod["name"], prod["sku"], qty, unit_cost, total_cost, full_stamp),
                )
                cur.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                    VALUES (?, ?, 'IN', ?, ?, ?, ?)
                    """,
                    (prod["id"], prod["sku"], qty, new_qty, f"Live Restock ({sup_name})", full_stamp),
                )
                _SIM_STATE["last_action"] = f"Live Add: +{qty} {prod['sku']} ({now_str})"

            _SIM_STATE["tick_count"] += 1
            conn.commit()
        finally:
            conn.close()
    invalidate_cache()


def _live_worker():
    while True:
        time.sleep(max(5, LIVE_SIM_INTERVAL))
        if _SIM_STATE["enabled"]:
            try:
                run_live_simulation_step()
            except Exception:
                pass


threading.Thread(target=_live_worker, daemon=True).start()


def require_roles(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            role = request.headers.get("X-Role", "").strip().lower()
            if role not in allowed_roles:
                return jsonify({"error": "आपके रोल को यह अनुमति नहीं है"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def require_admin(fn):
    return require_roles("admin")(fn)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username और Password डालो"}), 400

    with _DB_LOCK:
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()

    if not row or not verify_password(password, row["password_hash"]):
        return jsonify({"error": "गलत Username या Password"}), 401

    return jsonify({"username": row["username"], "role": row["role"]})


@app.route("/api/dashboard")
def dashboard():
    now = time.time()
    if (
        _DASHBOARD_CACHE["payload"] is not None
        and (now - _DASHBOARD_CACHE["timestamp"]) < CACHE_TTL_SECONDS
    ):
        return jsonify({"cached": True, **_DASHBOARD_CACHE["payload"]})

    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            total_products = cur.execute("SELECT COUNT(*) AS c FROM products").fetchone()["c"]
            total_stock = cur.execute(
                "SELECT COALESCE(SUM(quantity), 0) AS s FROM products"
            ).fetchone()["s"]
            low_stock = cur.execute(
                "SELECT COUNT(*) AS c FROM products WHERE quantity <= min_stock"
            ).fetchone()["c"]
            total_sales = cur.execute(
                "SELECT COALESCE(SUM(total_amount), 0) AS s FROM sales"
            ).fetchone()["s"]
            cat_rows = cur.execute("""
                SELECT category, COALESCE(SUM(quantity), 0) AS qty
                FROM products
                GROUP BY category
                ORDER BY qty DESC
            """).fetchall()
        finally:
            conn.close()

    payload = {
        "total_products": total_products,
        "total_stock": total_stock,
        "low_stock": low_stock,
        "total_sales": round(float(total_sales), 2),
        "categories": [r["category"] for r in cat_rows],
        "category_stock": [int(r["qty"]) for r in cat_rows],
    }
    _DASHBOARD_CACHE["timestamp"] = now
    _DASHBOARD_CACHE["payload"] = payload
    return jsonify({"cached": False, **payload})


@app.route("/api/live-activity")
def live_activity():
    with _DB_LOCK:
        conn = get_db()
        try:
            rows = conn.execute("""
                SELECT t.id, t.sku, COALESCE(p.name, t.sku) AS product_name,
                       t.txn_type, t.quantity_change, t.balance_after, t.note, t.txn_date
                FROM stock_transactions t
                LEFT JOIN products p ON p.id = t.product_id
                ORDER BY t.id DESC
                LIMIT 12
            """).fetchall()

            added_total = conn.execute("""
                SELECT COALESCE(SUM(quantity_change), 0) AS s
                FROM stock_transactions
                WHERE quantity_change > 0
            """).fetchone()["s"]

            removed_total = conn.execute("""
                SELECT COALESCE(SUM(ABS(quantity_change)), 0) AS s
                FROM stock_transactions
                WHERE quantity_change < 0
            """).fetchone()["s"]
        finally:
            conn.close()

    return jsonify({
        "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "sim_enabled": _SIM_STATE["enabled"],
        "last_action": _SIM_STATE["last_action"],
        "tick_count": _SIM_STATE["tick_count"],
        "total_stock_in": int(added_total),
        "total_stock_out": int(removed_total),
        "events": [dict(r) for r in rows],
    })


@app.route("/api/live-sim/toggle", methods=["POST"])
@require_admin
def toggle_live_sim():
    data = request.get_json(silent=True) or {}
    if "enabled" in data:
        _SIM_STATE["enabled"] = bool(data["enabled"])
    else:
        _SIM_STATE["enabled"] = not _SIM_STATE["enabled"]
    return jsonify({"sim_enabled": _SIM_STATE["enabled"]})


@app.route("/api/products", methods=["GET", "POST"])
def products_endpoint():
    if request.method == "POST":
        if request.headers.get("X-Role", "").strip().lower() != "admin":
            return jsonify({"error": "सिर्फ Admin नया Product जोड़ सकता है"}), 403

        data = request.get_json(silent=True) or {}
        name = str(data.get("name", "")).strip()
        sku = str(data.get("sku", "")).strip()
        barcode = str(data.get("barcode", "")).strip() or None
        category = str(data.get("category", "Other")).strip() or "Other"

        if not name or not sku:
            return jsonify({"error": "Product Name और SKU ज़रूरी हैं"}), 400

        try:
            purchase_price = float(data.get("purchase_price", 0))
            selling_price = float(data.get("selling_price", 0))
            quantity = int(data.get("quantity", 0))
            min_stock = int(data.get("min_stock", 5))
            if min(purchase_price, selling_price, quantity, min_stock) < 0:
                raise ValueError()
        except (TypeError, ValueError):
            return jsonify({"error": "Price और Quantity के लिए सही नंबर डालो"}), 400

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        with _DB_LOCK:
            conn = get_db()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    INSERT INTO products
                    (name, sku, barcode, category, purchase_price, selling_price, quantity, min_stock)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, sku, barcode, category, purchase_price, selling_price, quantity, min_stock),
                )
                prod_id = cur.lastrowid
                if quantity > 0:
                    cur.execute(
                        """
                        INSERT INTO stock_transactions
                        (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                        VALUES (?, ?, 'IN', ?, ?, 'Web Add Product', ?)
                        """,
                        (prod_id, sku, quantity, quantity, now_str),
                    )
                conn.commit()
            except sqlite3.IntegrityError:
                return jsonify({"error": "यह SKU पहले से मौजूद है"}), 409
            finally:
                conn.close()

        invalidate_cache()
        return jsonify({"id": prod_id, "message": "Product सेव हो गया!"}), 201

    q = request.args.get("q", "").strip()
    low_stock = request.args.get("low_stock", "0") == "1"
    page = max(1, int(request.args.get("page", 1)))
    per_page = min(50, max(1, int(request.args.get("per_page", 10))))

    where_sql = " WHERE 1=1"
    params = []
    if q:
        where_sql += " AND (name LIKE ? OR sku LIKE ? OR category LIKE ?)"
        like = f"%{q}%"
        params.extend([like, like, like])
    if low_stock:
        where_sql += " AND quantity <= min_stock"

    with _DB_LOCK:
        conn = get_db()
        try:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM products{where_sql}", params).fetchone()["c"]
            total_pages = max(1, math.ceil(total / per_page))
            if page > total_pages:
                page = total_pages
            offset = (page - 1) * per_page

            rows = conn.execute(
                f"""
                SELECT id, name, sku, category, purchase_price, selling_price, quantity, min_stock
                FROM products
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, per_page, offset],
            ).fetchall()
        finally:
            conn.close()

    return jsonify({
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "items": [dict(r) for r in rows],
    })


@app.route("/api/products/<int:product_id>", methods=["PUT", "DELETE"])
@require_admin
def product_item_endpoint(product_id):
    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            existing = cur.execute(
                "SELECT id, name, sku, quantity FROM products WHERE id = ?",
                (product_id,),
            ).fetchone()
            if not existing:
                return jsonify({"error": "Product नहीं मिला"}), 404

            if request.method == "DELETE":
                cur.execute("DELETE FROM products WHERE id = ?", (product_id,))
                conn.commit()
                invalidate_cache()
                return jsonify({"message": "Product डिलीट हो गया!"})

            data = request.get_json(silent=True) or {}
            name = str(data.get("name", "")).strip()
            sku = str(data.get("sku", "")).strip()
            category = str(data.get("category", "Other")).strip() or "Other"
            if not name or not sku:
                return jsonify({"error": "Name और SKU ज़रूरी हैं"}), 400

            try:
                selling_price = float(data.get("selling_price", 0))
                quantity = int(data.get("quantity", 0))
                min_stock = int(data.get("min_stock", 0))
                if min(selling_price, quantity, min_stock) < 0:
                    raise ValueError()
            except (TypeError, ValueError):
                return jsonify({"error": "Price और Stock के लिए सही नंबर डालो"}), 400

            cur.execute(
                """
                UPDATE products
                SET name = ?, sku = ?, category = ?, selling_price = ?, quantity = ?, min_stock = ?
                WHERE id = ?
                """,
                (name, sku, category, selling_price, quantity, min_stock, product_id),
            )

            diff = quantity - int(existing["quantity"])
            if diff != 0:
                txn_type = "IN" if diff > 0 else "ADJUST"
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
                cur.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                    VALUES (?, ?, ?, ?, ?, 'Web Edit Stock', ?)
                    """,
                    (product_id, sku, txn_type, diff, quantity, now_str),
                )
            conn.commit()
        except sqlite3.IntegrityError:
            return jsonify({"error": "यह SKU पहले से किसी और product में है"}), 409
        finally:
            conn.close()

    invalidate_cache()
    return jsonify({"message": "Product अपडेट हो गया!"})


@app.route("/api/suppliers", methods=["GET"])
@require_admin
def suppliers_endpoint():
    with _DB_LOCK:
        conn = get_db()
        try:
            rows = conn.execute(
                "SELECT id, name, phone, email, address FROM suppliers ORDER BY id ASC"
            ).fetchall()
            return jsonify({"items": [dict(r) for r in rows]})
        finally:
            conn.close()


@app.route("/api/purchases", methods=["POST"])
@require_admin
def record_purchase():
    data = request.get_json(silent=True) or {}
    sku = str(data.get("sku", "")).strip()
    try:
        supplier_id = int(data.get("supplier_id", 0))
        add_qty = int(data.get("quantity_added", 0))
        unit_cost = float(data.get("unit_cost", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "सही Supplier, Quantity और Cost डालो"}), 400

    if not sku or supplier_id <= 0 or add_qty <= 0 or unit_cost < 0:
        return jsonify({"error": "सभी फ़ील्ड सही से भरो"}), 400

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            sup = cur.execute("SELECT id, name FROM suppliers WHERE id = ?", (supplier_id,)).fetchone()
            if not sup:
                return jsonify({"error": "Supplier नहीं मिला"}), 404

            prod = cur.execute("SELECT id, name, sku, quantity FROM products WHERE sku = ?", (sku,)).fetchone()
            if not prod:
                return jsonify({"error": "यह SKU नहीं मिला"}), 404

            new_qty = int(prod["quantity"]) + add_qty
            total_cost = round(add_qty * unit_cost, 2)
            cur.execute("UPDATE products SET quantity = ?, purchase_price = ? WHERE id = ?", (new_qty, unit_cost, prod["id"]))
            cur.execute(
                """
                INSERT INTO purchases
                (supplier_id, supplier_name, product_id, product_name, sku,
                 quantity_added, unit_cost, total_cost, purchase_date)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (sup["id"], sup["name"], prod["id"], prod["name"], prod["sku"], add_qty, unit_cost, total_cost, now_str),
            )
            cur.execute(
                """
                INSERT INTO stock_transactions
                (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                VALUES (?, ?, 'IN', ?, ?, ?, ?)
                """,
                (prod["id"], prod["sku"], add_qty, new_qty, f"Purchase ({sup['name']})", now_str),
            )
            conn.commit()
        finally:
            conn.close()

    invalidate_cache()
    return jsonify({"message": f"+{add_qty} स्टॉक जुड़ गया! नया स्टॉक: {new_qty} (कुल लागत: ₹{total_cost})"}), 201


@app.route("/api/sales", methods=["POST"])
@require_roles("admin", "staff")
def record_sale():
    data = request.get_json(silent=True) or {}
    sku = str(data.get("sku", "")).strip()
    try:
        qty = int(data.get("quantity_sold", 0))
    except (TypeError, ValueError):
        qty = 0

    if not sku or qty <= 0:
        return jsonify({"error": "सही SKU और Quantity डालो"}), 400

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _DB_LOCK:
        conn = get_db()
        try:
            cur = conn.cursor()
            prod = cur.execute(
                "SELECT id, name, sku, selling_price, quantity FROM products WHERE sku = ?",
                (sku,),
            ).fetchone()
            if not prod:
                return jsonify({"error": "यह SKU नहीं मिला"}), 404
            if prod["quantity"] < qty:
                return jsonify({"error": f"स्टॉक कम है, उपलब्ध: {prod['quantity']}"}), 400

            new_qty = int(prod["quantity"]) - qty
            total_amt = round(float(prod["selling_price"]) * qty, 2)
            cur.execute("UPDATE products SET quantity = ? WHERE id = ?", (new_qty, prod["id"]))
            cur.execute(
                """
                INSERT INTO sales
                (product_id, product_name, sku, quantity_sold, unit_price, total_amount, sale_date)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (prod["id"], prod["name"], prod["sku"], qty, prod["selling_price"], total_amt, now_str),
            )
            cur.execute(
                """
                INSERT INTO stock_transactions
                (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                VALUES (?, ?, 'OUT', ?, ?, 'Web Sale', ?)
                """,
                (prod["id"], prod["sku"], -qty, new_qty, now_str),
            )
            conn.commit()
        finally:
            conn.close()

    invalidate_cache()
    return jsonify({"total_amount": total_amt, "remaining_stock": new_qty})


@app.route("/api/history")
def history_endpoint():
    with _DB_LOCK:
        conn = get_db()
        try:
            sales_rows = conn.execute("""
                SELECT product_name, sku, quantity_sold, total_amount, sale_date
                FROM sales ORDER BY id DESC LIMIT 10
            """).fetchall()
            txn_rows = conn.execute("""
                SELECT sku, txn_type, quantity_change, balance_after, note, txn_date
                FROM stock_transactions ORDER BY id DESC LIMIT 15
            """).fetchall()
        finally:
            conn.close()

    return jsonify({
        "sales": [dict(r) for r in sales_rows],
        "transactions": [dict(r) for r in txn_rows],
    })


@app.route("/api/seed", methods=["POST"])
@require_admin
def seed_sample_data():
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    with _DB_LOCK:
        conn = get_db()
        added = 0
        try:
            cur = conn.cursor()
            ensure_suppliers_seeded(cur)
            for name, sku, cat, buy_p, sell_p, qty, min_s in SAMPLE_PRODUCTS:
                exists = cur.execute("SELECT id FROM products WHERE sku = ?", (sku,)).fetchone()
                if not exists:
                    cur.execute(
                        """
                        INSERT INTO products
                        (name, sku, barcode, category, purchase_price, selling_price, quantity, min_stock)
                        VALUES (?, ?, NULL, ?, ?, ?, ?, ?)
                        """,
                        (name, sku, cat, buy_p, sell_p, qty, min_s),
                    )
                    pid = cur.lastrowid
                    cur.execute(
                        """
                        INSERT INTO stock_transactions
                        (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
                        VALUES (?, ?, 'IN', ?, ?, 'Sample Seed', ?)
                        """,
                        (pid, sku, qty, qty, now_str),
                    )
                    added += 1
            conn.commit()
        finally:
            conn.close()

    invalidate_cache()
    return jsonify({"message": f"{added} नए सैंपल प्रोडक्ट्स ऐड हो गए!"})


@app.route("/api/db/backup", methods=["POST"])
@require_admin
def backup_db():
    if not os.path.exists(DB_NAME):
        return jsonify({"error": "inventory.db nahi mili"}), 404
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"inventory_backup_{stamp}.db")
    with _DB_LOCK:
        shutil.copy2(DB_NAME, dest)
    return jsonify({"message": f"Backup ban gaya: {dest}"})


@app.route("/api/export/<kind>")
def export_csv(kind):
    with _DB_LOCK:
        conn = get_db()
        try:
            if kind == "products":
                rows = conn.execute(
                    "SELECT id, name, sku, category, selling_price, quantity, min_stock FROM products ORDER BY id ASC"
                ).fetchall()
                headers = ["ID", "Name", "SKU", "Category", "Selling Price", "Quantity", "Min Stock"]
            elif kind == "sales":
                rows = conn.execute(
                    "SELECT id, product_name, sku, quantity_sold, unit_price, total_amount, sale_date FROM sales ORDER BY id DESC"
                ).fetchall()
                headers = ["ID", "Product Name", "SKU", "Quantity Sold", "Unit Price", "Total Amount", "Sale Date"]
            else:
                return jsonify({"error": "Invalid export type"}), 400
        finally:
            conn.close()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    for r in rows:
        writer.writerow([r[h.lower().replace(" ", "_")] for h in headers])

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={kind}.csv"},
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", debug=True, port=port)
