import csv
from datetime import datetime
from functools import wraps
import hashlib
import io
import math
import os
import sqlite3
import time
from flask import Flask, Response, jsonify, render_template, request

app = Flask(__name__)

DB_NAME = "inventory.db"
CACHE_TTL_SECONDS = 15
_DASHBOARD_CACHE = {"timestamp": 0.0, "payload": None}


def get_db():
    conn = sqlite3.connect(DB_NAME)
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


def ensure_schema():
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'staff'))
            )
        """)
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

        cur.execute("SELECT COUNT(*) AS cnt FROM users")
        if cur.fetchone()["cnt"] == 0:
            cur.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("admin", hash_password("admin123"), "admin"),
            )
            cur.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("staff", hash_password("staff123"), "staff"),
            )

        conn.commit()
    finally:
        conn.close()


ensure_schema()


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        role = request.headers.get("X-Role", "").strip().lower()
        if role != "admin":
            return jsonify({"error": "यह काम सिर्फ Admin कर सकता है"}), 403
        return fn(*args, **kwargs)

    return wrapper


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
        conn = get_db()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO products
                (name, sku, barcode, category, purchase_price, selling_price, quantity, min_stock)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    sku,
                    barcode,
                    category,
                    purchase_price,
                    selling_price,
                    quantity,
                    min_stock,
                ),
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

    conn = get_db()
    try:
        total = conn.execute(
            f"SELECT COUNT(*) AS c FROM products{where_sql}", params
        ).fetchone()["c"]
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


@app.route("/api/suppliers", methods=["GET", "POST"])
def suppliers_endpoint():
    conn = get_db()
    try:
        if request.method == "POST":
            if request.headers.get("X-Role", "").strip().lower() != "admin":
                return jsonify({"error": "सिर्फ Admin Supplier जोड़ सकता है"}), 403

            data = request.get_json(silent=True) or {}
            name = str(data.get("name", "")).strip()
            phone = str(data.get("phone", "")).strip()
            email = str(data.get("email", "")).strip()
            address = str(data.get("address", "")).strip()

            if not name or not phone:
                return jsonify({"error": "Supplier Name और Phone ज़रूरी हैं"}), 400

            cur = conn.cursor()
            cur.execute(
                "INSERT INTO suppliers (name, phone, email, address) VALUES (?, ?, ?, ?)",
                (name, phone, email, address),
            )
            conn.commit()
            return jsonify({"id": cur.lastrowid, "message": "Supplier सेव हो गया!"}), 201

        rows = conn.execute(
            "SELECT id, name, phone, email, address FROM suppliers ORDER BY id DESC"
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
    conn = get_db()
    try:
        cur = conn.cursor()
        sup = cur.execute(
            "SELECT id, name FROM suppliers WHERE id = ?", (supplier_id,)
        ).fetchone()
        if not sup:
            return jsonify({"error": "Supplier नहीं मिला"}), 404

        prod = cur.execute(
            "SELECT id, name, sku, quantity FROM products WHERE sku = ?",
            (sku,),
        ).fetchone()
        if not prod:
            return jsonify({"error": "यह SKU नहीं मिला"}), 404

        new_qty = int(prod["quantity"]) + add_qty
        total_cost = round(add_qty * unit_cost, 2)

        cur.execute(
            "UPDATE products SET quantity = ?, purchase_price = ? WHERE id = ?",
            (new_qty, unit_cost, prod["id"]),
        )
        cur.execute(
            """
            INSERT INTO purchases
            (supplier_id, supplier_name, product_id, product_name, sku,
             quantity_added, unit_cost, total_cost, purchase_date)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sup["id"],
                sup["name"],
                prod["id"],
                prod["name"],
                prod["sku"],
                add_qty,
                unit_cost,
                total_cost,
                now_str,
            ),
        )
        cur.execute(
            """
            INSERT INTO stock_transactions
            (product_id, sku, txn_type, quantity_change, balance_after, note, txn_date)
            VALUES (?, ?, 'IN', ?, ?, ?, ?)
            """,
            (
                prod["id"],
                prod["sku"],
                add_qty,
                new_qty,
                f"Purchase ({sup['name']})",
                now_str,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    invalidate_cache()
    return jsonify({
        "message": f"+{add_qty} स्टॉक जुड़ गया! नया स्टॉक: {new_qty} (कुल लागत: ₹{total_cost})"
    }), 201


@app.route("/api/sales", methods=["POST"])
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
    conn = get_db()
    try:
        sales_rows = conn.execute("""
            SELECT product_name, sku, quantity_sold, total_amount, sale_date
            FROM sales
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()
        txn_rows = conn.execute("""
            SELECT sku, txn_type, quantity_change, balance_after, note, txn_date
            FROM stock_transactions
            ORDER BY id DESC
            LIMIT 15
        """).fetchall()
    finally:
        conn.close()

    return jsonify({
        "sales": [dict(r) for r in sales_rows],
        "transactions": [dict(r) for r in txn_rows],
    })


@app.route("/api/export/<kind>")
def export_csv(kind):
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
    app.run(debug=True, port=5000)