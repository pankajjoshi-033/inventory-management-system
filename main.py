import csv
from datetime import datetime, timedelta
import hashlib
import os
from pathlib import Path
import sqlite3
from tkinter import filedialog, messagebox
import customtkinter as ctk

# ---------------- DATABASE, SECURITY & CACHE ----------------

DB_NAME = "inventory.db"
PAGE_SIZE = 10
CURRENT_USER = {"username": None, "role": None}
CURRENT_THEME = "light"
DASHBOARD_CACHE = {"data": None}


def connect_db():
    return sqlite3.connect(DB_NAME)


def invalidate_dashboard_cache():
    DASHBOARD_CACHE["data"] = None


def hash_password(password, salt_hex=None):
    if salt_hex is None:
        salt = os.urandom(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100_000
    )
    return f"{salt_hex}:{dk.hex()}"


def verify_password(password, stored_value):
    try:
        salt_hex, _ = stored_value.split(":", 1)
        return hash_password(password, salt_hex) == stored_value
    except ValueError:
        return False


def _ensure_barcode_column(cursor):
    cursor.execute("PRAGMA table_info(products)")
    cols = [info[1] for info in cursor.fetchall()]
    if "barcode" not in cols:
        cursor.execute("ALTER TABLE products ADD COLUMN barcode TEXT")


def create_database():
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'staff'))
            )
        """)
        cursor.execute("""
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
        _ensure_barcode_column(cursor)

        cursor.execute("""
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
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS suppliers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                phone TEXT NOT NULL,
                email TEXT,
                address TEXT
            )
        """)
        cursor.execute("""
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
        cursor.execute("""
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

        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_products_sku ON products(sku)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_products_barcode ON products(barcode)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_products_category ON products(category)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_products_low_stock ON products(quantity, min_stock)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_sales_date ON sales(sale_date)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_purchases_date ON purchases(purchase_date)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_txn_sku ON stock_transactions(sku)"
        )

        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("admin", hash_password("admin123"), "admin"),
            )
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("staff", hash_password("staff123"), "staff"),
            )

        conn.commit()
    finally:
        conn.close()


create_database()


def is_admin():
    return CURRENT_USER.get("role") == "admin"


def seed_sample_data():
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "Only Admin can load sample data."
        )
        return

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    sample_suppliers = [
        (
            "Apex Distributors",
            "9876543210",
            "sales@apexdist.in",
            "Haldwani Industrial Area",
        ),
        (
            "Himalaya Wholesale",
            "9811223344",
            "orders@himalayawholesale.in",
            "Nainital Road, Haldwani",
        ),
    ]
    sample_products = [
        (
            "Wireless Mouse",
            "SKU-1001",
            "8901001001",
            "Electronics",
            320.0,
            499.0,
            35,
            8,
        ),
        (
            "Mechanical Keyboard",
            "SKU-1002",
            "8901001002",
            "Electronics",
            1450.0,
            2199.0,
            4,
            6,
        ),
        (
            "Cotton T-Shirt",
            "SKU-1003",
            "8901001003",
            "Clothing",
            220.0,
            399.0,
            50,
            10,
        ),
        (
            "A4 Notebook Pack",
            "SKU-1004",
            "8901001004",
            "Stationery",
            180.0,
            290.0,
            3,
            10,
        ),
        (
            "Office Desk Chair",
            "SKU-1005",
            "8901001005",
            "Furniture",
            3400.0,
            4899.0,
            12,
            3,
        ),
        (
            "Green Tea Box",
            "SKU-1006",
            "8901001006",
            "Food",
            110.0,
            175.0,
            2,
            8,
        ),
    ]

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM suppliers")
        if cursor.fetchone()[0] == 0:
            cursor.executemany(
                "INSERT INTO suppliers (name, phone, email, address) VALUES (?, ?, ?, ?)",
                sample_suppliers,
            )

        added_count = 0
        for name, sku, barcode, cat, p_price, s_price, qty, min_stk in sample_products:
            try:
                cursor.execute(
                    """
                    INSERT INTO products
                    (name, sku, barcode, category, purchase_price,
                     selling_price, quantity, min_stock)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, sku, barcode, cat, p_price, s_price, qty, min_stk),
                )
                pid = cursor.lastrowid
                cursor.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change,
                     balance_after, note, txn_date)
                    VALUES (?, ?, 'IN', ?, ?, 'Sample Seed Stock', ?)
                    """,
                    (pid, sku, qty, qty, now_str),
                )
                added_count += 1
            except sqlite3.IntegrityError:
                pass

        conn.commit()
    finally:
        conn.close()

    invalidate_dashboard_cache()
    messagebox.showinfo(
        "Sample Data",
        f"Sample data ready! ({added_count} new sample products added.)",
    )
    show_dashboard()


# ---------------- CSV EXPORT HELPERS ----------------


def _save_csv_dialog(default_prefix, headers, rows):
    if not rows:
        messagebox.showinfo("No Data", "No records available to export.")
        return

    default_name = (
        f"{default_prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    file_path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        initialfile=default_name,
        filetypes=[("CSV files", "*.csv")],
    )
    if not file_path:
        return

    try:
        with open(file_path, mode="w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            writer.writerows(rows)
        messagebox.showinfo(
            "Exported", f"File saved as:\n{Path(file_path).name}"
        )
    except OSError as err:
        messagebox.showerror("Export Error", str(err))


def export_products_csv():
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, name, sku, barcode, category,
                   purchase_price, selling_price, quantity, min_stock
            FROM products
            ORDER BY id ASC
        """)
        rows = cursor.fetchall()
    finally:
        conn.close()

    _save_csv_dialog(
        "products",
        [
            "ID",
            "Name",
            "SKU",
            "Barcode",
            "Category",
            "Purchase Price",
            "Selling Price",
            "Quantity",
            "Min Stock",
        ],
        rows,
    )


def export_sales_csv():
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, product_id, product_name, sku,
                   quantity_sold, unit_price, total_amount, sale_date
            FROM sales
            ORDER BY id DESC
        """)
        rows = cursor.fetchall()
    finally:
        conn.close()

    _save_csv_dialog(
        "sales",
        [
            "Sale ID",
            "Product ID",
            "Product Name",
            "SKU",
            "Quantity Sold",
            "Unit Price",
            "Total Amount",
            "Sale Date",
        ],
        rows,
    )


def export_transactions_csv():
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, product_id, sku, txn_type,
                   quantity_change, balance_after, note, txn_date
            FROM stock_transactions
            ORDER BY id DESC
        """)
        rows = cursor.fetchall()
    finally:
        conn.close()

    _save_csv_dialog(
        "stock_transactions",
        [
            "Txn ID",
            "Product ID",
            "SKU",
            "Type",
            "Quantity Change",
            "Balance After",
            "Note",
            "Date",
        ],
        rows,
    )


# ---------------- APPLICATION & THEME ----------------

ctk.set_appearance_mode(CURRENT_THEME)
ctk.set_default_color_theme("blue")

app = ctk.CTk()
app.title("Inventory Management System")
app.geometry("1220x740")
app.minsize(1000, 620)

active_view_refresh = {"fn": None}


def toggle_theme():
    global CURRENT_THEME
    CURRENT_THEME = "dark" if CURRENT_THEME == "light" else "light"
    ctk.set_appearance_mode(CURRENT_THEME)
    if callable(active_view_refresh["fn"]):
        active_view_refresh["fn"]()


def clear_root():
    for widget in app.winfo_children():
        widget.destroy()


# ---------------- LOGIN SCREEN ----------------


def show_login():
    CURRENT_USER["username"] = None
    CURRENT_USER["role"] = None
    active_view_refresh["fn"] = show_login
    clear_root()

    app.grid_columnconfigure(0, weight=1)
    app.grid_columnconfigure(1, weight=0)
    app.grid_rowconfigure(0, weight=1)

    bg = ctk.CTkFrame(app, fg_color="#17243A", corner_radius=0)
    bg.grid(row=0, column=0, sticky="nsew")
    bg.grid_columnconfigure(0, weight=1)
    bg.grid_rowconfigure(0, weight=1)

    card = ctk.CTkFrame(
        bg, width=420, fg_color=("white", "#1E293B"), corner_radius=14
    )
    card.grid(row=0, column=0, padx=20, pady=20)
    card.grid_propagate(False)
    card.configure(height=450)

    ctk.CTkLabel(
        card,
        text="INVENTORY MANAGER",
        font=("Arial", 22, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(pady=(34, 6))

    ctk.CTkLabel(
        card,
        text="Sign in to access your workspace",
        font=("Arial", 13),
        text_color=("#667085", "#94A3B8"),
    ).pack(pady=(0, 22))

    ctk.CTkLabel(
        card,
        text="Username",
        font=("Arial", 13, "bold"),
        text_color=("#344054", "#E2E8F0"),
    ).pack(anchor="w", padx=32, pady=(4, 3))

    user_entry = ctk.CTkEntry(
        card, placeholder_text="Enter username", height=40
    )
    user_entry.pack(fill="x", padx=32, pady=4)
    user_entry.insert(0, "admin")

    ctk.CTkLabel(
        card,
        text="Password",
        font=("Arial", 13, "bold"),
        text_color=("#344054", "#E2E8F0"),
    ).pack(anchor="w", padx=32, pady=(10, 3))

    pass_entry = ctk.CTkEntry(
        card, placeholder_text="Enter password", show="*", height=40
    )
    pass_entry.pack(fill="x", padx=32, pady=4)
    pass_entry.insert(0, "admin123")

    def attempt_login(_event=None):
        uname = user_entry.get().strip()
        pwd = pass_entry.get()

        if not uname or not pwd:
            messagebox.showwarning(
                "Missing Details", "Enter both username and password."
            )
            return

        conn = connect_db()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT password_hash, role FROM users WHERE username = ?",
                (uname,),
            )
            row = cursor.fetchone()
        finally:
            conn.close()

        if not row or not verify_password(pwd, row[0]):
            messagebox.showerror(
                "Login Failed", "Invalid username or password."
            )
            return

        CURRENT_USER["username"] = uname
        CURRENT_USER["role"] = row[1]
        build_main_shell()

    pass_entry.bind("<Return>", attempt_login)

    ctk.CTkButton(
        card,
        text="Sign In",
        height=44,
        font=("Arial", 15, "bold"),
        command=attempt_login,
    ).pack(fill="x", padx=32, pady=(22, 12))

    ctk.CTkLabel(
        card,
        text="Demo Accounts:\nAdmin: admin / admin123   |   Staff: staff / staff123",
        font=("Arial", 11),
        text_color=("#667085", "#94A3B8"),
    ).pack(pady=(4, 16))


# ---------------- MAIN SHELL ----------------

content = None


def clear_content():
    if content is not None:
        for widget in content.winfo_children():
            widget.destroy()


def build_main_shell():
    global content
    clear_root()

    app.grid_columnconfigure(0, weight=0)
    app.grid_columnconfigure(1, weight=1)
    app.grid_rowconfigure(0, weight=1)

    sidebar = ctk.CTkFrame(
        app, width=215, corner_radius=0, fg_color="#17243A"
    )
    sidebar.grid(row=0, column=0, sticky="nsew")
    sidebar.grid_propagate(False)

    ctk.CTkLabel(
        sidebar,
        text="INVENTORY\nMANAGER",
        font=("Arial", 22, "bold"),
        text_color="white",
    ).pack(pady=(28, 8))

    role_badge = (
        f"{CURRENT_USER['username']} ({CURRENT_USER['role'].upper()})"
    )
    ctk.CTkLabel(
        sidebar,
        text=role_badge,
        font=("Arial", 12, "bold"),
        text_color="#93C5FD",
    ).pack(pady=(0, 20))

    content = ctk.CTkFrame(
        app, fg_color=("#F3F6FB", "#0F172A"), corner_radius=0
    )
    content.grid(row=0, column=1, sticky="nsew")
    content.grid_columnconfigure(0, weight=1)
    content.grid_rowconfigure(0, weight=1)

    menu_items = [
        ("Dashboard", show_dashboard),
        ("Products", lambda: show_products()),
        ("Billing", show_billing),
    ]
    if is_admin():
        menu_items.append(("Suppliers", show_suppliers))
        menu_items.append(("Reports", lambda: show_reports()))
        menu_items.append(("Users", show_users))

    for item, function in menu_items:
        ctk.CTkButton(
            sidebar,
            text=item,
            height=40,
            corner_radius=8,
            fg_color="transparent",
            hover_color="#29415F",
            text_color="white",
            anchor="w",
            command=function,
        ).pack(fill="x", padx=15, pady=4)

    ctk.CTkButton(
        sidebar,
        text="Logout",
        height=38,
        corner_radius=8,
        fg_color="#DC2626",
        hover_color="#B91C1C",
        text_color="white",
        command=show_login,
    ).pack(side="bottom", fill="x", padx=15, pady=(6, 18))

    theme_label = (
        "Dark Mode" if CURRENT_THEME == "light" else "Light Mode"
    )
    ctk.CTkButton(
        sidebar,
        text=theme_label,
        height=36,
        corner_radius=8,
        fg_color="#334155",
        hover_color="#475569",
        text_color="white",
        command=toggle_theme,
    ).pack(side="bottom", fill="x", padx=15, pady=(4, 4))

    show_dashboard()


# ---------------- DASHBOARD (CACHED) ----------------


def _get_dashboard_metrics():
    if DASHBOARD_CACHE["data"] is not None:
        return DASHBOARD_CACHE["data"]

    conn = connect_db()
    try:
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM products")
        total_products = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COALESCE(SUM(quantity), 0) FROM products"
        )
        total_stock = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM products
            WHERE quantity <= min_stock
        """)
        low_stock = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COALESCE(SUM(total_amount), 0) FROM sales"
        )
        total_sales = float(cursor.fetchone()[0])

        cursor.execute(
            "SELECT COALESCE(SUM(total_cost), 0) FROM purchases"
        )
        total_purchases = float(cursor.fetchone()[0])

        cursor.execute("""
            SELECT COALESCE(
                SUM(s.quantity_sold * (s.unit_price - p.purchase_price)),
                0
            )
            FROM sales s
            LEFT JOIN products p ON s.product_id = p.id
            WHERE p.purchase_price IS NOT NULL
        """)
        realized_profit = float(cursor.fetchone()[0])
    finally:
        conn.close()

    metrics = {
        "total_products": total_products,
        "total_stock": total_stock,
        "low_stock": low_stock,
        "total_sales": total_sales,
        "total_purchases": total_purchases,
        "realized_profit": realized_profit,
    }
    DASHBOARD_CACHE["data"] = metrics
    return metrics


def show_dashboard():
    active_view_refresh["fn"] = show_dashboard
    clear_content()

    m = _get_dashboard_metrics()

    page = ctk.CTkFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=25)
    page.grid_columnconfigure(0, weight=1)

    ctk.CTkLabel(
        page,
        text="Dashboard Overview",
        font=("Arial", 28, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(0, 6))

    ctk.CTkLabel(
        page,
        text=f"Logged in as {CURRENT_USER['username']} ({CURRENT_USER['role'].title()})  •  Cached Stats Active",
        font=("Arial", 13),
        text_color=("#667085", "#94A3B8"),
    ).pack(anchor="w", pady=(0, 20))

    stats_frame = ctk.CTkFrame(page, fg_color="transparent")
    stats_frame.pack(fill="x")

    stats = [
        ("Total Products", m["total_products"], "#2563EB", None),
        ("Available Stock", m["total_stock"], "#059669", None),
        (
            "Low Stock Items",
            m["low_stock"],
            "#D97706",
            lambda: show_products(low_stock_only=True),
        ),
        (
            "Total Sales",
            f"₹{m['total_sales']:.2f}",
            "#7C3AED",
            None,
        ),
    ]
    if is_admin():
        stats.append((
            "Total Purchases",
            f"₹{m['total_purchases']:.2f}",
            "#EA580C",
            None,
        ))
        stats.append((
            "Est. Profit",
            f"₹{m['realized_profit']:.2f}",
            "#0D9488",
            None,
        ))

    for i, (name, value, color, click_cmd) in enumerate(stats):
        card = ctk.CTkFrame(
            stats_frame,
            fg_color=("white", "#1E293B"),
            corner_radius=12,
        )
        card.grid(row=0, column=i, padx=4, pady=10, sticky="ew")
        stats_frame.grid_columnconfigure(i, weight=1)

        ctk.CTkLabel(
            card,
            text=name,
            font=("Arial", 12),
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=(18, 6))

        ctk.CTkLabel(
            card,
            text=str(value),
            font=("Arial", 20, "bold"),
            text_color=color,
        ).pack(pady=(0, 10 if click_cmd else 18))

        if click_cmd:
            ctk.CTkButton(
                card,
                text="View Low Stock",
                height=24,
                width=98,
                fg_color="#FEF3C7",
                hover_color="#FDE68A",
                text_color="#B45309",
                font=("Arial", 11, "bold"),
                command=click_cmd,
            ).pack(pady=(0, 12))

    actions = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    actions.pack(fill="x", pady=20)

    ctk.CTkLabel(
        actions,
        text="Quick Actions",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(16, 10))

    ctk.CTkButton(
        actions,
        text="View / Manage Products",
        height=40,
        command=lambda: show_products(),
    ).pack(fill="x", padx=20, pady=5)

    ctk.CTkButton(
        actions,
        text="Create New Bill",
        height=40,
        fg_color="#059669",
        hover_color="#047857",
        command=show_billing,
    ).pack(fill="x", padx=20, pady=(5, 14))

    if is_admin():
        ctk.CTkButton(
            actions,
            text="Manage Suppliers & Purchases",
            height=40,
            fg_color="#D97706",
            hover_color="#B45309",
            command=show_suppliers,
        ).pack(fill="x", padx=20, pady=(0, 8))

        export_row = ctk.CTkFrame(actions, fg_color="transparent")
        export_row.pack(fill="x", padx=20, pady=4)

        ctk.CTkButton(
            export_row,
            text="Export Products CSV",
            height=38,
            fg_color="#334155",
            hover_color="#1E293B",
            command=export_products_csv,
        ).pack(side="left", fill="x", expand=True, padx=(0, 6))

        ctk.CTkButton(
            export_row,
            text="Export Sales CSV",
            height=38,
            fg_color="#334155",
            hover_color="#1E293B",
            command=export_sales_csv,
        ).pack(side="left", fill="x", expand=True, padx=(6, 0))

        ctk.CTkButton(
            actions,
            text="Load Sample Inventory Data",
            height=36,
            fg_color="#475569",
            hover_color="#334155",
            command=seed_sample_data,
        ).pack(fill="x", padx=20, pady=(8, 18))

    ctk.CTkLabel(
        page,
        text="Inventory Management System | Version 2.0 (Optimized)",
        text_color="#98A2B3",
    ).pack(side="bottom", pady=10)


# ---------------- EDIT / DELETE HELPERS ----------------


def delete_product(
    product_id, name, current_search="", low_stock_only=False, page_num=1
):
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "Only Admin users can delete products."
        )
        return

    confirm = messagebox.askyesno(
        "Confirm Delete",
        f"Are you sure you want to delete '{name}'?",
    )
    if not confirm:
        return

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "DELETE FROM products WHERE id = ?", (product_id,)
        )
        conn.commit()
    except sqlite3.Error as error:
        messagebox.showerror("Database Error", str(error))
        return
    finally:
        conn.close()

    invalidate_dashboard_cache()
    messagebox.showinfo("Deleted", "Product deleted successfully!")
    show_products(current_search, low_stock_only, page_num)


def open_edit_window(
    product_id, current_search="", low_stock_only=False, page_num=1
):
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "Only Admin users can edit products."
        )
        return

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT name, sku, barcode, category, purchase_price,
                   selling_price, quantity, min_stock
            FROM products WHERE id = ?
            """,
            (product_id,),
        )
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        messagebox.showerror("Not Found", "Product not found.")
        return

    (
        old_name,
        old_sku,
        old_barcode,
        old_cat,
        old_purchase,
        old_selling,
        old_qty,
        old_min,
    ) = row

    modal = ctk.CTkToplevel(app)
    modal.title("Edit Product")
    modal.geometry("460x680")
    modal.grab_set()

    container = ctk.CTkScrollableFrame(modal, fg_color="transparent")
    container.pack(fill="both", expand=True, padx=20, pady=20)

    ctk.CTkLabel(
        container,
        text="Edit Product Details",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(0, 15))

    edit_fields = {}

    def make_field(label_text, initial_val):
        ctk.CTkLabel(
            container,
            text=label_text,
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", pady=(8, 3))
        entry = ctk.CTkEntry(container, height=36)
        entry.insert(0, "" if initial_val is None else str(initial_val))
        entry.pack(fill="x", pady=3)
        edit_fields[label_text] = entry

    make_field("Product Name", old_name)
    make_field("SKU / Product ID", old_sku)
    make_field("Barcode / QR Code", old_barcode or "")

    ctk.CTkLabel(
        container,
        text="Category",
        font=("Arial", 13, "bold"),
        text_color=("#344054", "#E2E8F0"),
    ).pack(anchor="w", pady=(8, 3))

    categories = [
        "Electronics",
        "Clothing",
        "Food",
        "Furniture",
        "Stationery",
        "Other",
    ]
    cat_menu = ctk.CTkOptionMenu(container, values=categories, height=36)
    cat_menu.set(old_cat if old_cat in categories else "Other")
    cat_menu.pack(fill="x", pady=3)

    make_field("Purchase Price", old_purchase)
    make_field("Selling Price", old_selling)
    make_field("Quantity", old_qty)
    make_field("Minimum Stock", old_min)

    def update_product():
        try:
            new_name = edit_fields["Product Name"].get().strip()
            new_sku = edit_fields["SKU / Product ID"].get().strip()
            new_barcode = (
                edit_fields["Barcode / QR Code"].get().strip() or None
            )
            new_cat = cat_menu.get()

            if not new_name or not new_sku:
                messagebox.showwarning(
                    "Required Fields",
                    "Product Name and SKU are required.",
                    parent=modal,
                )
                return

            new_purchase = float(
                edit_fields["Purchase Price"].get().strip()
            )
            new_selling = float(
                edit_fields["Selling Price"].get().strip()
            )
            new_qty = int(edit_fields["Quantity"].get().strip())
            new_min = int(edit_fields["Minimum Stock"].get().strip())

            if (
                new_purchase < 0
                or new_selling < 0
                or new_qty < 0
                or new_min < 0
            ):
                raise ValueError

            db_conn = connect_db()
            try:
                db_cursor = db_conn.cursor()
                db_cursor.execute(
                    """
                    UPDATE products
                    SET name = ?, sku = ?, barcode = ?, category = ?,
                        purchase_price = ?, selling_price = ?,
                        quantity = ?, min_stock = ?
                    WHERE id = ?
                    """,
                    (
                        new_name,
                        new_sku,
                        new_barcode,
                        new_cat,
                        new_purchase,
                        new_selling,
                        new_qty,
                        new_min,
                        product_id,
                    ),
                )
                qty_diff = new_qty - int(old_qty)
                if qty_diff != 0:
                    txn_type = "IN" if qty_diff > 0 else "ADJUST"
                    db_cursor.execute(
                        """
                        INSERT INTO stock_transactions
                        (product_id, sku, txn_type, quantity_change,
                         balance_after, note, txn_date)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            product_id,
                            new_sku,
                            txn_type,
                            qty_diff,
                            new_qty,
                            f"Edited by {CURRENT_USER['username']}",
                            datetime.now().strftime("%Y-%m-%d %H:%M"),
                        ),
                    )
                db_conn.commit()
            finally:
                db_conn.close()

            invalidate_dashboard_cache()
            messagebox.showinfo(
                "Updated", "Product updated successfully!", parent=modal
            )
            modal.destroy()
            show_products(current_search, low_stock_only, page_num)

        except sqlite3.IntegrityError:
            messagebox.showerror(
                "Duplicate SKU",
                "This Product SKU already exists.",
                parent=modal,
            )
        except ValueError:
            messagebox.showerror(
                "Invalid Input",
                "Enter valid non-negative prices and whole numbers for stock.",
                parent=modal,
            )
        except sqlite3.Error as error:
            messagebox.showerror(
                "Database Error", str(error), parent=modal
            )

    ctk.CTkButton(
        container,
        text="Update Product",
        height=42,
        font=("Arial", 14, "bold"),
        command=update_product,
    ).pack(fill="x", pady=(20, 8))

    ctk.CTkButton(
        container,
        text="Cancel",
        height=38,
        fg_color="#667085",
        command=modal.destroy,
    ).pack(fill="x")


# ---------------- PRODUCT MANAGEMENT ----------------


def show_products(search_text="", low_stock_only=False, page_num=1):
    active_view_refresh["fn"] = lambda: show_products(
        search_text, low_stock_only, page_num
    )
    clear_content()
    page_num = max(1, int(page_num))

    page = ctk.CTkScrollableFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=20)

    title_text = (
        "Product Management — Low Stock Filter"
        if low_stock_only
        else "Product Management"
    )
    ctk.CTkLabel(
        page,
        text=title_text,
        font=("Arial", 27, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(5, 20))

    if is_admin():
        form = ctk.CTkFrame(
            page, fg_color=("white", "#1E293B"), corner_radius=12
        )
        form.pack(fill="x", pady=10)

        ctk.CTkLabel(
            form,
            text="Add New Product",
            font=("Arial", 20, "bold"),
            text_color=("#17243A", "#F8FAFC"),
        ).pack(anchor="w", padx=20, pady=20)

        fields = {}

        def add_field(label, placeholder):
            ctk.CTkLabel(
                form,
                text=label,
                font=("Arial", 13, "bold"),
                text_color=("#344054", "#E2E8F0"),
            ).pack(anchor="w", padx=20, pady=(8, 3))

            entry = ctk.CTkEntry(
                form, placeholder_text=placeholder, height=38
            )
            entry.pack(fill="x", padx=20, pady=4)
            fields[label] = entry

        add_field("Product Name", "Enter product name")
        add_field("SKU / Product ID", "Enter unique SKU")
        add_field("Barcode / QR Code", "Enter or scan barcode (optional)")

        ctk.CTkLabel(
            form,
            text="Category",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(8, 3))

        category = ctk.CTkOptionMenu(
            form,
            values=[
                "Electronics",
                "Clothing",
                "Food",
                "Furniture",
                "Stationery",
                "Other",
            ],
            height=38,
        )
        category.pack(fill="x", padx=20, pady=4)

        add_field("Purchase Price", "Enter purchase price")
        add_field("Selling Price", "Enter selling price")
        add_field("Quantity", "Enter available quantity")
        add_field("Minimum Stock", "Enter minimum stock level")

        def save_product():
            try:
                name = fields["Product Name"].get().strip()
                sku = fields["SKU / Product ID"].get().strip()
                barcode_val = (
                    fields["Barcode / QR Code"].get().strip() or None
                )
                cat = category.get()

                if not name or not sku:
                    messagebox.showwarning(
                        "Required Fields",
                        "Product Name and SKU are required.",
                    )
                    return

                purchase = float(fields["Purchase Price"].get().strip())
                selling = float(fields["Selling Price"].get().strip())
                quantity = int(fields["Quantity"].get().strip())
                minimum = int(fields["Minimum Stock"].get().strip())

                if (
                    purchase < 0
                    or selling < 0
                    or quantity < 0
                    or minimum < 0
                ):
                    raise ValueError

                conn = connect_db()
                try:
                    cursor = conn.cursor()
                    cursor.execute(
                        """
                        INSERT INTO products
                        (name, sku, barcode, category, purchase_price,
                         selling_price, quantity, min_stock)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            name,
                            sku,
                            barcode_val,
                            cat,
                            purchase,
                            selling,
                            quantity,
                            minimum,
                        ),
                    )
                    prod_id = cursor.lastrowid
                    if quantity > 0:
                        cursor.execute(
                            """
                            INSERT INTO stock_transactions
                            (product_id, sku, txn_type, quantity_change,
                             balance_after, note, txn_date)
                            VALUES (?, ?, 'IN', ?, ?, ?, ?)
                            """,
                            (
                                prod_id,
                                sku,
                                quantity,
                                quantity,
                                f"Added by {CURRENT_USER['username']}",
                                datetime.now().strftime("%Y-%m-%d %H:%M"),
                            ),
                        )
                    conn.commit()
                finally:
                    conn.close()

                invalidate_dashboard_cache()
                messagebox.showinfo(
                    "Success", "Product saved successfully!"
                )
                show_products(search_text, low_stock_only, 1)

            except sqlite3.IntegrityError:
                messagebox.showerror(
                    "Duplicate SKU",
                    "This Product SKU already exists.",
                )
            except ValueError:
                messagebox.showerror(
                    "Invalid Input",
                    "Enter valid non-negative prices and whole numbers for stock.",
                )
            except sqlite3.Error as error:
                messagebox.showerror("Database Error", str(error))

        ctk.CTkButton(
            form,
            text="Save Product",
            height=45,
            font=("Arial", 15, "bold"),
            command=save_product,
        ).pack(fill="x", padx=20, pady=25)

    search_frame = ctk.CTkFrame(page, fg_color="transparent")
    search_frame.pack(fill="x", pady=15)

    search_entry = ctk.CTkEntry(
        search_frame,
        placeholder_text="Search by Name, SKU, Barcode or Category...",
        height=40,
    )
    search_entry.pack(
        side="left", fill="x", expand=True, padx=(0, 10)
    )
    search_entry.insert(0, search_text)

    ctk.CTkButton(
        search_frame,
        text="Search",
        width=95,
        height=40,
        command=lambda: show_products(
            search_entry.get().strip(), low_stock_only, 1
        ),
    ).pack(side="left", padx=4)

    ctk.CTkButton(
        search_frame,
        text="Low Stock" if not low_stock_only else "All Items",
        width=110,
        height=40,
        fg_color="#D97706" if not low_stock_only else "#2563EB",
        hover_color="#B45309" if not low_stock_only else "#1D4ED8",
        command=lambda: show_products(
            search_entry.get().strip(), not low_stock_only, 1
        ),
    ).pack(side="left", padx=4)

    ctk.CTkButton(
        search_frame,
        text="Clear",
        width=75,
        height=40,
        fg_color="#667085",
        command=lambda: show_products("", False, 1),
    ).pack(side="left", padx=(4, 0))

    table_header_bar = ctk.CTkFrame(page, fg_color="transparent")
    table_header_bar.pack(fill="x", pady=(20, 10))

    ctk.CTkLabel(
        table_header_bar,
        text="Low Stock Products" if low_stock_only else "Saved Products",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(side="left")

    if is_admin():
        ctk.CTkButton(
            table_header_bar,
            text="Export CSV",
            width=110,
            height=32,
            fg_color="#334155",
            hover_color="#1E293B",
            command=export_products_csv,
        ).pack(side="right")

    where_sql = " WHERE 1=1"
    params = []

    if search_text:
        where_sql += (
            " AND (name LIKE ? OR sku LIKE ? OR barcode LIKE ? OR category LIKE ?)"
        )
        like_val = f"%{search_text}%"
        params.extend([like_val, like_val, like_val, like_val])

    if low_stock_only:
        where_sql += " AND quantity <= min_stock"

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"SELECT COUNT(*) FROM products{where_sql}", params
        )
        total_matching = cursor.fetchone()[0]

        total_pages = max(1, (total_matching + PAGE_SIZE - 1) // PAGE_SIZE)
        if page_num > total_pages:
            page_num = total_pages
        offset = (page_num - 1) * PAGE_SIZE

        cursor.execute(
            f"""
            SELECT id, name, sku, category, selling_price, quantity, min_stock
            FROM products
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, PAGE_SIZE, offset],
        )
        products = cursor.fetchall()
    finally:
        conn.close()

    table = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    table.pack(fill="x", pady=5)

    headers = ["Name", "SKU", "Category", "Price", "Qty / Min"]
    if is_admin():
        headers.append("Actions")

    header_row = ctk.CTkFrame(table, fg_color=("#E9EFF8", "#334155"))
    header_row.pack(fill="x", padx=8, pady=8)

    for i, header in enumerate(headers):
        ctk.CTkLabel(
            header_row,
            text=header,
            font=("Arial", 12, "bold"),
            text_color=("#17243A", "#F8FAFC"),
            width=110 if i < 5 else 150,
        ).grid(row=0, column=i, padx=3, pady=8)

    if not products:
        empty_msg = (
            "No low-stock products right now."
            if low_stock_only
            else "No products added yet."
        )
        ctk.CTkLabel(
            table,
            text=empty_msg,
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=20)
        return

    for prod_id, name, sku, cat, price, qty, min_stk in products:
        is_low = int(qty) <= int(min_stk)
        row = ctk.CTkFrame(
            table,
            fg_color=("#FFFBEB", "#451A03") if is_low else "transparent",
            corner_radius=6,
        )
        row.pack(fill="x", padx=8, pady=4)

        try:
            formatted_price = (
                f"₹{float(price):.2f}" if price is not None else "₹0.00"
            )
        except (TypeError, ValueError):
            formatted_price = "₹0.00"

        qty_display = f"{qty} / {min_stk}" + (" (LOW)" if is_low else "")
        display_vals = [name, sku, cat, formatted_price, qty_display]

        for col_idx, val in enumerate(display_vals):
            txt_color = (
                ("#B45309", "#FBBF24")
                if (is_low and col_idx == 4)
                else ("#344054", "#E2E8F0")
            )
            font_weight = "bold" if (is_low and col_idx == 4) else "normal"
            ctk.CTkLabel(
                row,
                text=str(val),
                width=110,
                text_color=txt_color,
                font=("Arial", 12, font_weight),
            ).grid(row=0, column=col_idx, padx=3, pady=8)

        if is_admin():
            actions_cell = ctk.CTkFrame(row, fg_color="transparent")
            actions_cell.grid(row=0, column=5, padx=3, pady=6)

            ctk.CTkButton(
                actions_cell,
                text="Edit",
                width=62,
                height=28,
                fg_color="#2563EB",
                hover_color="#1D4ED8",
                command=lambda pid=prod_id: open_edit_window(
                    pid, search_text, low_stock_only, page_num
                ),
            ).pack(side="left", padx=2)

            ctk.CTkButton(
                actions_cell,
                text="Delete",
                width=66,
                height=28,
                fg_color="#DC2626",
                hover_color="#B91C1C",
                command=lambda pid=prod_id, pname=name: delete_product(
                    pid, pname, search_text, low_stock_only, page_num
                ),
            ).pack(side="left", padx=2)

    pager = ctk.CTkFrame(page, fg_color="transparent")
    pager.pack(fill="x", pady=(10, 20))

    ctk.CTkButton(
        pager,
        text="Previous",
        width=95,
        height=34,
        fg_color="#334155" if page_num > 1 else "#94A3B8",
        command=lambda: show_products(
            search_text, low_stock_only, max(1, page_num - 1)
        ),
    ).pack(side="left")

    ctk.CTkLabel(
        pager,
        text=f"Page {page_num} of {total_pages}  (Total: {total_matching})",
        font=("Arial", 13, "bold"),
        text_color=("#344054", "#E2E8F0"),
    ).pack(side="left", padx=16)

    ctk.CTkButton(
        pager,
        text="Next",
        width=95,
        height=34,
        fg_color="#334155" if page_num < total_pages else "#94A3B8",
        command=lambda: show_products(
            search_text, low_stock_only, min(total_pages, page_num + 1)
        ),
    ).pack(side="left")


# ---------------- SUPPLIERS & PURCHASES ----------------


def show_suppliers():
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "Suppliers & Purchases are Admin-only."
        )
        return

    active_view_refresh["fn"] = show_suppliers
    clear_content()

    page = ctk.CTkScrollableFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=20)

    ctk.CTkLabel(
        page,
        text="Suppliers & Purchases",
        font=("Arial", 27, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(5, 20))

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, name, phone, email, address FROM suppliers ORDER BY id DESC"
        )
        suppliers_list = cursor.fetchall()

        cursor.execute(
            "SELECT id, name, sku, purchase_price, quantity FROM products ORDER BY name ASC"
        )
        products_list = cursor.fetchall()

        cursor.execute("""
            SELECT supplier_name, product_name, sku,
                   quantity_added, total_cost, purchase_date
            FROM purchases
            ORDER BY id DESC
            LIMIT 12
        """)
        recent_purchases = cursor.fetchall()
    finally:
        conn.close()

    sup_card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    sup_card.pack(fill="x", pady=10)

    ctk.CTkLabel(
        sup_card,
        text="Add Supplier",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(16, 10))

    sup_name_entry = ctk.CTkEntry(
        sup_card, placeholder_text="Supplier / Company Name *", height=36
    )
    sup_name_entry.pack(fill="x", padx=20, pady=4)

    sup_phone_entry = ctk.CTkEntry(
        sup_card, placeholder_text="Phone Number *", height=36
    )
    sup_phone_entry.pack(fill="x", padx=20, pady=4)

    sup_email_entry = ctk.CTkEntry(
        sup_card, placeholder_text="Email (optional)", height=36
    )
    sup_email_entry.pack(fill="x", padx=20, pady=4)

    sup_addr_entry = ctk.CTkEntry(
        sup_card, placeholder_text="Address (optional)", height=36
    )
    sup_addr_entry.pack(fill="x", padx=20, pady=4)

    def add_supplier():
        sname = sup_name_entry.get().strip()
        sphone = sup_phone_entry.get().strip()
        semail = sup_email_entry.get().strip()
        saddr = sup_addr_entry.get().strip()

        if not sname or not sphone:
            messagebox.showwarning(
                "Required Fields",
                "Supplier Name and Phone Number are required.",
            )
            return

        db_conn = connect_db()
        try:
            db_cursor = db_conn.cursor()
            db_cursor.execute(
                """
                INSERT INTO suppliers (name, phone, email, address)
                VALUES (?, ?, ?, ?)
                """,
                (sname, sphone, semail, saddr),
            )
            db_conn.commit()
        finally:
            db_conn.close()

        messagebox.showinfo("Saved", "Supplier added successfully!")
        show_suppliers()

    ctk.CTkButton(
        sup_card,
        text="Save Supplier",
        height=40,
        font=("Arial", 14, "bold"),
        command=add_supplier,
    ).pack(fill="x", padx=20, pady=(10, 18))

    pur_card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    pur_card.pack(fill="x", pady=12)

    ctk.CTkLabel(
        pur_card,
        text="Record Stock Purchase (+Stock)",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(16, 10))

    if not suppliers_list or not products_list:
        ctk.CTkLabel(
            pur_card,
            text="Add at least one supplier and one product to record purchases.",
            text_color=("#667085", "#94A3B8"),
        ).pack(padx=20, pady=(0, 18))
    else:
        sup_map = {f"{s[1]} ({s[2]})": s[0] for s in suppliers_list}
        prod_map = {}
        prod_labels = []
        for pid, pname, psku, pcost, pqty in products_list:
            lbl = f"{pname} ({psku}) - Cost ₹{float(pcost):.2f} [Qty: {pqty}]"
            prod_labels.append(lbl)
            prod_map[lbl] = {
                "id": pid,
                "name": pname,
                "sku": psku,
                "cost": float(pcost),
                "qty": int(pqty),
            }

        sup_var = ctk.StringVar(value=list(sup_map.keys())[0])
        prod_var = ctk.StringVar(value=prod_labels[0])

        ctk.CTkLabel(
            pur_card,
            text="Supplier",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(4, 2))
        ctk.CTkOptionMenu(
            pur_card,
            values=list(sup_map.keys()),
            variable=sup_var,
            height=36,
        ).pack(fill="x", padx=20, pady=3)

        ctk.CTkLabel(
            pur_card,
            text="Product",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(6, 2))
        ctk.CTkOptionMenu(
            pur_card,
            values=prod_labels,
            variable=prod_var,
            height=36,
        ).pack(fill="x", padx=20, pady=3)

        ctk.CTkLabel(
            pur_card,
            text="Quantity to Add",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(6, 2))
        pur_qty_entry = ctk.CTkEntry(
            pur_card, placeholder_text="Enter quantity added", height=36
        )
        pur_qty_entry.insert(0, "10")
        pur_qty_entry.pack(fill="x", padx=20, pady=3)

        ctk.CTkLabel(
            pur_card,
            text="Unit Purchase Cost (₹)",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(6, 2))
        pur_cost_entry = ctk.CTkEntry(
            pur_card, placeholder_text="Enter unit cost", height=36
        )
        pur_cost_entry.insert(0, str(prod_map[prod_labels[0]]["cost"]))
        pur_cost_entry.pack(fill="x", padx=20, pady=3)

        def record_purchase():
            sel_sup_label = sup_var.get()
            sel_prod = prod_map.get(prod_var.get())
            if not sel_prod:
                return

            try:
                add_qty = int(pur_qty_entry.get().strip())
                unit_cost = float(pur_cost_entry.get().strip())
            except ValueError:
                messagebox.showerror(
                    "Invalid Input",
                    "Enter valid quantity and unit cost.",
                )
                return

            if add_qty <= 0 or unit_cost < 0:
                messagebox.showwarning(
                    "Invalid Values",
                    "Quantity must be > 0 and cost must be >= 0.",
                )
                return

            total_cost = round(add_qty * unit_cost, 2)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
            sup_id = sup_map[sel_sup_label]

            db_conn = connect_db()
            try:
                db_cursor = db_conn.cursor()
                db_cursor.execute(
                    """
                    UPDATE products
                    SET quantity = quantity + ?, purchase_price = ?
                    WHERE id = ?
                    """,
                    (add_qty, unit_cost, sel_prod["id"]),
                )
                db_cursor.execute(
                    "SELECT quantity FROM products WHERE id = ?",
                    (sel_prod["id"],),
                )
                new_balance = db_cursor.fetchone()[0]

                db_cursor.execute(
                    """
                    INSERT INTO purchases
                    (supplier_id, supplier_name, product_id, product_name,
                     sku, quantity_added, unit_cost, total_cost, purchase_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sup_id,
                        sel_sup_label,
                        sel_prod["id"],
                        sel_prod["name"],
                        sel_prod["sku"],
                        add_qty,
                        unit_cost,
                        total_cost,
                        now_str,
                    ),
                )
                db_cursor.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change,
                     balance_after, note, txn_date)
                    VALUES (?, ?, 'IN', ?, ?, ?, ?)
                    """,
                    (
                        sel_prod["id"],
                        sel_prod["sku"],
                        add_qty,
                        new_balance,
                        f"Purchase from {sel_sup_label}",
                        now_str,
                    ),
                )
                db_conn.commit()
            finally:
                db_conn.close()

            invalidate_dashboard_cache()
            messagebox.showinfo(
                "Purchase Recorded",
                f"Added {add_qty} units to {sel_prod['name']}.\nTotal Cost: ₹{total_cost:.2f}",
            )
            show_suppliers()

        ctk.CTkButton(
            pur_card,
            text="Record Purchase & Update Stock",
            height=42,
            font=("Arial", 14, "bold"),
            fg_color="#D97706",
            hover_color="#B45309",
            command=record_purchase,
        ).pack(fill="x", padx=20, pady=(12, 18))

    ctk.CTkLabel(
        page,
        text="Saved Suppliers",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(16, 8))

    sup_table = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    sup_table.pack(fill="x", pady=4)

    if not suppliers_list:
        ctk.CTkLabel(
            sup_table,
            text="No suppliers added yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=16)
    else:
        for _, sname, sphone, semail, saddr in suppliers_list:
            r = ctk.CTkFrame(sup_table, fg_color="transparent")
            r.pack(fill="x", padx=12, pady=4)
            ctk.CTkLabel(
                r,
                text=f"{sname}  |  {sphone}  |  {semail or '-'}  |  {saddr or '-'}",
                text_color=("#344054", "#E2E8F0"),
            ).pack(anchor="w", pady=4)

    ctk.CTkLabel(
        page,
        text="Recent Purchases",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(18, 8))

    pur_table = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    pur_table.pack(fill="x", pady=4)

    if not recent_purchases:
        ctk.CTkLabel(
            pur_table,
            text="No purchases recorded yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=16)
    else:
        for p_sup, p_prod, p_sku, p_qty, p_tot, p_dt in recent_purchases:
            r = ctk.CTkFrame(pur_table, fg_color="transparent")
            r.pack(fill="x", padx=12, pady=4)
            ctk.CTkLabel(
                r,
                text=f"{p_prod} ({p_sku})  |  +{p_qty}  |  ₹{float(p_tot):.2f}  |  {p_sup}  |  {p_dt}",
                text_color=("#344054", "#E2E8F0"),
            ).pack(anchor="w", pady=4)


# ---------------- BILLING & SALES ----------------


def show_billing():
    active_view_refresh["fn"] = show_billing
    clear_content()

    page = ctk.CTkScrollableFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=20)

    ctk.CTkLabel(
        page,
        text="Billing & Sales",
        font=("Arial", 27, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(5, 20))

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, name, sku, barcode, selling_price, quantity
            FROM products
            ORDER BY name ASC
        """)
        all_products = cursor.fetchall()

        cursor.execute("""
            SELECT product_name, sku, quantity_sold,
                   unit_price, total_amount, sale_date
            FROM sales
            ORDER BY id DESC
            LIMIT 15
        """)
        recent_sales = cursor.fetchall()
    finally:
        conn.close()

    bill_card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    bill_card.pack(fill="x", pady=10)

    ctk.CTkLabel(
        bill_card,
        text="Create Sale Bill",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(18, 12))

    if not all_products:
        ctk.CTkLabel(
            bill_card,
            text="No products available for billing. Add products first.",
            text_color=("#667085", "#94A3B8"),
        ).pack(padx=20, pady=(0, 20))
    else:
        product_map = {}
        lookup_index = {}
        dropdown_labels = []

        for pid, pname, psku, pbarcode, pprice, pqty in all_products:
            label = f"{pname} ({psku}) - ₹{float(pprice):.2f} [Stock: {pqty}]"
            dropdown_labels.append(label)
            product_map[label] = {
                "id": pid,
                "name": pname,
                "sku": psku,
                "barcode": pbarcode,
                "price": float(pprice),
                "stock": int(pqty),
            }
            lookup_index[psku.lower()] = label
            if pbarcode:
                lookup_index[str(pbarcode).strip().lower()] = label

        # Quick Barcode / SKU Lookup
        scan_row = ctk.CTkFrame(bill_card, fg_color="transparent")
        scan_row.pack(fill="x", padx=20, pady=(2, 8))

        scan_entry = ctk.CTkEntry(
            scan_row,
            placeholder_text="Scan/enter Barcode or SKU and press Enter...",
            height=36,
        )
        scan_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        selected_var = ctk.StringVar(value=dropdown_labels[0])

        info_label = ctk.CTkLabel(
            bill_card,
            text="",
            font=("Arial", 13),
            text_color="#2563EB",
        )
        info_label.pack(anchor="w", padx=20, pady=(4, 6))

        ctk.CTkLabel(
            bill_card,
            text="Quantity to Sell",
            font=("Arial", 13, "bold"),
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=(6, 3))

        qty_entry = ctk.CTkEntry(
            bill_card, placeholder_text="Enter quantity", height=38
        )
        qty_entry.insert(0, "1")
        qty_entry.pack(fill="x", padx=20, pady=4)

        total_preview = ctk.CTkLabel(
            bill_card,
            text="Bill Total: ₹0.00",
            font=("Arial", 16, "bold"),
            text_color="#059669",
        )
        total_preview.pack(anchor="w", padx=20, pady=(10, 6))

        def refresh_bill_preview(*_args):
            item = product_map.get(selected_var.get())
            if not item:
                return
            bc_txt = f"  |  Barcode: {item['barcode']}" if item.get("barcode") else ""
            info_label.configure(
                text=f"Unit Price: ₹{item['price']:.2f}  |  Available Stock: {item['stock']}{bc_txt}"
            )
            try:
                q = int(qty_entry.get().strip())
                if q > 0:
                    total_preview.configure(
                        text=f"Bill Total: ₹{item['price'] * q:.2f}"
                    )
                else:
                    total_preview.configure(text="Bill Total: ₹0.00")
            except ValueError:
                total_preview.configure(text="Bill Total: ₹0.00")

        def apply_scan_lookup(_event=None):
            code = scan_entry.get().strip().lower()
            if not code:
                return
            matched_label = lookup_index.get(code)
            if matched_label:
                selected_var.set(matched_label)
                refresh_bill_preview()
                scan_entry.delete(0, "end")
            else:
                messagebox.showwarning(
                    "Not Found", f"No product found for code '{code}'."
                )

        ctk.CTkButton(
            scan_row,
            text="Find Code",
            width=95,
            height=36,
            command=apply_scan_lookup,
        ).pack(side="left")
        scan_entry.bind("<Return>", apply_scan_lookup)

        product_menu = ctk.CTkOptionMenu(
            bill_card,
            values=dropdown_labels,
            variable=selected_var,
            height=38,
            command=refresh_bill_preview,
        )
        product_menu.pack(fill="x", padx=20, pady=4)
        qty_entry.bind("<KeyRelease>", refresh_bill_preview)
        refresh_bill_preview()

        def generate_bill():
            item = product_map.get(selected_var.get())
            if not item:
                messagebox.showerror("Error", "Please select a product.")
                return

            try:
                sell_qty = int(qty_entry.get().strip())
            except ValueError:
                messagebox.showerror(
                    "Invalid Quantity",
                    "Please enter a valid whole number for quantity.",
                )
                return

            if sell_qty <= 0:
                messagebox.showwarning(
                    "Invalid Quantity",
                    "Quantity must be greater than 0.",
                )
                return

            if sell_qty > item["stock"]:
                messagebox.showerror(
                    "Insufficient Stock",
                    f"Only {item['stock']} unit(s) available in stock.",
                )
                return

            total_amt = round(item["price"] * sell_qty, 2)
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

            db_conn = connect_db()
            try:
                db_cursor = db_conn.cursor()
                db_cursor.execute(
                    """
                    UPDATE products
                    SET quantity = quantity - ?
                    WHERE id = ? AND quantity >= ?
                    """,
                    (sell_qty, item["id"], sell_qty),
                )
                if db_cursor.rowcount == 0:
                    messagebox.showerror(
                        "Stock Error",
                        "Stock changed. Please refresh and try again.",
                    )
                    return

                db_cursor.execute(
                    "SELECT quantity FROM products WHERE id = ?",
                    (item["id"],),
                )
                new_balance = db_cursor.fetchone()[0]

                db_cursor.execute(
                    """
                    INSERT INTO sales
                    (product_id, product_name, sku, quantity_sold,
                     unit_price, total_amount, sale_date)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["id"],
                        item["name"],
                        item["sku"],
                        sell_qty,
                        item["price"],
                        total_amt,
                        now_str,
                    ),
                )
                db_cursor.execute(
                    """
                    INSERT INTO stock_transactions
                    (product_id, sku, txn_type, quantity_change,
                     balance_after, note, txn_date)
                    VALUES (?, ?, 'OUT', ?, ?, ?, ?)
                    """,
                    (
                        item["id"],
                        item["sku"],
                        -sell_qty,
                        new_balance,
                        f"Sale by {CURRENT_USER['username']}",
                        now_str,
                    ),
                )
                db_conn.commit()
            except sqlite3.Error as error:
                messagebox.showerror("Database Error", str(error))
                return
            finally:
                db_conn.close()

            invalidate_dashboard_cache()
            messagebox.showinfo(
                "Bill Generated",
                f"Sold {sell_qty} x {item['name']}\nTotal Amount: ₹{total_amt:.2f}",
            )
            show_billing()

        ctk.CTkButton(
            bill_card,
            text="Generate Bill & Update Stock",
            height=44,
            font=("Arial", 14, "bold"),
            fg_color="#059669",
            hover_color="#047857",
            command=generate_bill,
        ).pack(fill="x", padx=20, pady=(10, 22))

    sales_header_bar = ctk.CTkFrame(page, fg_color="transparent")
    sales_header_bar.pack(fill="x", pady=(20, 10))

    ctk.CTkLabel(
        sales_header_bar,
        text="Recent Sales",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(side="left")

    if is_admin():
        ctk.CTkButton(
            sales_header_bar,
            text="Export CSV",
            width=110,
            height=32,
            fg_color="#334155",
            hover_color="#1E293B",
            command=export_sales_csv,
        ).pack(side="right")

    sales_table = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    sales_table.pack(fill="x", pady=5)

    s_headers = ["Product", "SKU", "Qty", "Rate", "Total", "Date"]
    s_header_row = ctk.CTkFrame(
        sales_table, fg_color=("#E9EFF8", "#334155")
    )
    s_header_row.pack(fill="x", padx=8, pady=8)

    for idx, h in enumerate(s_headers):
        ctk.CTkLabel(
            s_header_row,
            text=h,
            font=("Arial", 12, "bold"),
            text_color=("#17243A", "#F8FAFC"),
            width=115,
        ).grid(row=0, column=idx, padx=3, pady=8)

    if not recent_sales:
        ctk.CTkLabel(
            sales_table,
            text="No sales recorded yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=18)
    else:
        for s_name, s_sku, s_qty, s_rate, s_total, s_date in recent_sales:
            s_row = ctk.CTkFrame(sales_table, fg_color="transparent")
            s_row.pack(fill="x", padx=8, pady=4)

            vals = [
                s_name,
                s_sku,
                s_qty,
                f"₹{float(s_rate):.2f}",
                f"₹{float(s_total):.2f}",
                s_date,
            ]
            for c_idx, v in enumerate(vals):
                ctk.CTkLabel(
                    s_row,
                    text=str(v),
                    width=115,
                    text_color=("#344054", "#E2E8F0"),
                ).grid(row=0, column=c_idx, padx=3, pady=6)


# ---------------- REPORTS & STOCK HISTORY ----------------


def _period_cutoff(period_key):
    now = datetime.now()
    if period_key == "Today":
        return now.strftime("%Y-%m-%d 00:00")
    if period_key == "7 Days":
        return (now - timedelta(days=7)).strftime("%Y-%m-%d %H:%M")
    if period_key == "30 Days":
        return (now - timedelta(days=30)).strftime("%Y-%m-%d %H:%M")
    return None


def show_reports(period="All Time"):
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "Reports & Analytics are Admin-only."
        )
        return

    active_view_refresh["fn"] = lambda: show_reports(period)
    clear_content()

    page = ctk.CTkScrollableFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=20)

    ctk.CTkLabel(
        page,
        text="Reports, Analytics & Stock Ledger",
        font=("Arial", 27, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(5, 16))

    filter_bar = ctk.CTkFrame(page, fg_color="transparent")
    filter_bar.pack(fill="x", pady=(0, 14))

    for p_label in ["Today", "7 Days", "30 Days", "All Time"]:
        is_active = period == p_label
        ctk.CTkButton(
            filter_bar,
            text=p_label,
            width=95,
            height=34,
            fg_color="#2563EB" if is_active else "#E2E8F0",
            text_color="white" if is_active else "#1E293B",
            hover_color="#1D4ED8" if is_active else "#CBD5E1",
            command=lambda p=p_label: show_reports(p),
        ).pack(side="left", padx=(0, 8))

    cutoff = _period_cutoff(period)

    conn = connect_db()
    try:
        cursor = conn.cursor()

        if cutoff:
            cursor.execute(
                "SELECT COALESCE(SUM(total_amount), 0) FROM sales WHERE sale_date >= ?",
                (cutoff,),
            )
            p_sales = float(cursor.fetchone()[0])

            cursor.execute(
                "SELECT COALESCE(SUM(total_cost), 0) FROM purchases WHERE purchase_date >= ?",
                (cutoff,),
            )
            p_purchases = float(cursor.fetchone()[0])
        else:
            cursor.execute(
                "SELECT COALESCE(SUM(total_amount), 0) FROM sales"
            )
            p_sales = float(cursor.fetchone()[0])

            cursor.execute(
                "SELECT COALESCE(SUM(total_cost), 0) FROM purchases"
            )
            p_purchases = float(cursor.fetchone()[0])

        cursor.execute("""
            SELECT p.name, p.sku, COALESCE(SUM(s.quantity_sold), 0) AS units_sold
            FROM products p
            LEFT JOIN sales s ON p.id = s.product_id
            GROUP BY p.id, p.name, p.sku
            ORDER BY units_sold DESC, p.name ASC
            LIMIT 5
        """)
        fast_moving = cursor.fetchall()

        cursor.execute("""
            SELECT p.name, p.sku, COALESCE(SUM(s.quantity_sold), 0) AS units_sold, p.quantity
            FROM products p
            LEFT JOIN sales s ON p.id = s.product_id
            GROUP BY p.id, p.name, p.sku, p.quantity
            ORDER BY units_sold ASC, p.name ASC
            LIMIT 5
        """)
        slow_moving = cursor.fetchall()

        cursor.execute("""
            SELECT sku, txn_type, quantity_change, balance_after, note, txn_date
            FROM stock_transactions
            ORDER BY id DESC
            LIMIT 20
        """)
        txns = cursor.fetchall()
    finally:
        conn.close()

    summary_card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    summary_card.pack(fill="x", pady=8)

    ctk.CTkLabel(
        summary_card,
        text=f"Summary ({period})",
        font=("Arial", 18, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(14, 8))

    ctk.CTkLabel(
        summary_card,
        text=f"Sales: ₹{p_sales:.2f}   |   Purchases: ₹{p_purchases:.2f}   |   Net Cashflow (Sales - Purchases): ₹{(p_sales - p_purchases):.2f}",
        font=("Arial", 14, "bold"),
        text_color=("#344054", "#E2E8F0"),
    ).pack(anchor="w", padx=20, pady=(0, 16))

    move_grid = ctk.CTkFrame(page, fg_color="transparent")
    move_grid.pack(fill="x", pady=10)
    move_grid.grid_columnconfigure(0, weight=1)
    move_grid.grid_columnconfigure(1, weight=1)

    fast_card = ctk.CTkFrame(
        move_grid, fg_color=("white", "#1E293B"), corner_radius=12
    )
    fast_card.grid(row=0, column=0, padx=(0, 6), pady=4, sticky="nsew")
    ctk.CTkLabel(
        fast_card,
        text="Fast-Moving Products (Top Sold)",
        font=("Arial", 16, "bold"),
        text_color="#059669",
    ).pack(anchor="w", padx=16, pady=(14, 8))
    if not fast_moving:
        ctk.CTkLabel(
            fast_card,
            text="No product data yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(padx=16, pady=(0, 14))
    else:
        for fname, fsku, funits in fast_moving:
            ctk.CTkLabel(
                fast_card,
                text=f"• {fname} ({fsku}) — {funits} sold",
                text_color=("#344054", "#E2E8F0"),
            ).pack(anchor="w", padx=16, pady=3)
        ctk.CTkLabel(fast_card, text="", height=8).pack()

    slow_card = ctk.CTkFrame(
        move_grid, fg_color=("white", "#1E293B"), corner_radius=12
    )
    slow_card.grid(row=0, column=1, padx=(6, 0), pady=4, sticky="nsew")
    ctk.CTkLabel(
        slow_card,
        text="Slow-Moving Products (Lowest Sold)",
        font=("Arial", 16, "bold"),
        text_color="#D97706",
    ).pack(anchor="w", padx=16, pady=(14, 8))
    if not slow_moving:
        ctk.CTkLabel(
            slow_card,
            text="No product data yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(padx=16, pady=(0, 14))
    else:
        for sname, ssku, sunits, sqty in slow_moving:
            ctk.CTkLabel(
                slow_card,
                text=f"• {sname} ({ssku}) — {sunits} sold [Stock: {sqty}]",
                text_color=("#344054", "#E2E8F0"),
            ).pack(anchor="w", padx=16, pady=3)
        ctk.CTkLabel(slow_card, text="", height=8).pack()

    txn_hdr = ctk.CTkFrame(page, fg_color="transparent")
    txn_hdr.pack(fill="x", pady=(18, 8))

    ctk.CTkLabel(
        txn_hdr,
        text="Stock Transaction History (Recent 20)",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(side="left")

    ctk.CTkButton(
        txn_hdr,
        text="Export Ledger CSV",
        width=135,
        height=32,
        fg_color="#334155",
        hover_color="#1E293B",
        command=export_transactions_csv,
    ).pack(side="right")

    txn_table = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    txn_table.pack(fill="x", pady=4)

    if not txns:
        ctk.CTkLabel(
            txn_table,
            text="No stock transactions recorded yet.",
            text_color=("#667085", "#94A3B8"),
        ).pack(pady=16)
    else:
        for t_sku, t_type, t_chg, t_bal, t_note, t_dt in txns:
            sign = "+" if int(t_chg) > 0 else ""
            color = "#059669" if int(t_chg) > 0 else "#DC2626"
            r = ctk.CTkFrame(txn_table, fg_color="transparent")
            r.pack(fill="x", padx=12, pady=3)
            ctk.CTkLabel(
                r,
                text=f"[{t_type}] {t_sku}  |  {sign}{t_chg}  |  Bal: {t_bal}  |  {t_note or '-'}  |  {t_dt}",
                text_color=color if t_type != "ADJUST" else "#D97706",
            ).pack(anchor="w", pady=3)


# ---------------- USER MANAGEMENT (ADMIN) ----------------


def show_users():
    if not is_admin():
        messagebox.showerror(
            "Access Denied", "User Management is Admin-only."
        )
        return

    active_view_refresh["fn"] = show_users
    clear_content()

    page = ctk.CTkScrollableFrame(content, fg_color="transparent")
    page.grid(row=0, column=0, sticky="nsew", padx=25, pady=20)

    ctk.CTkLabel(
        page,
        text="User & Role Management",
        font=("Arial", 27, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", pady=(5, 20))

    card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    card.pack(fill="x", pady=10)

    ctk.CTkLabel(
        card,
        text="Create New User",
        font=("Arial", 20, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(16, 10))

    u_entry = ctk.CTkEntry(
        card, placeholder_text="New username", height=38
    )
    u_entry.pack(fill="x", padx=20, pady=4)

    p_entry = ctk.CTkEntry(
        card, placeholder_text="Password (min 6 chars)", show="*", height=38
    )
    p_entry.pack(fill="x", padx=20, pady=4)

    role_menu = ctk.CTkOptionMenu(
        card, values=["staff", "admin"], height=38
    )
    role_menu.pack(fill="x", padx=20, pady=6)

    def create_user():
        uname = u_entry.get().strip()
        pwd = p_entry.get()
        role = role_menu.get()

        if len(uname) < 3 or len(pwd) < 6:
            messagebox.showwarning(
                "Invalid Input",
                "Username must be >= 3 chars and password >= 6 chars.",
            )
            return

        conn = connect_db()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (uname, hash_password(pwd), role),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            messagebox.showerror(
                "Duplicate User", "This username already exists."
            )
            return
        finally:
            conn.close()

        messagebox.showinfo("Created", f"User '{uname}' ({role}) created!")
        show_users()

    ctk.CTkButton(
        card,
        text="Create Account",
        height=42,
        font=("Arial", 14, "bold"),
        command=create_user,
    ).pack(fill="x", padx=20, pady=(10, 18))

    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, username, role FROM users ORDER BY id ASC"
        )
        all_users = cursor.fetchall()
    finally:
        conn.close()

    list_card = ctk.CTkFrame(
        page, fg_color=("white", "#1E293B"), corner_radius=12
    )
    list_card.pack(fill="x", pady=12)

    ctk.CTkLabel(
        list_card,
        text="Existing Accounts",
        font=("Arial", 18, "bold"),
        text_color=("#17243A", "#F8FAFC"),
    ).pack(anchor="w", padx=20, pady=(14, 8))

    for _, uname, urole in all_users:
        ctk.CTkLabel(
            list_card,
            text=f"• {uname}  —  Role: {urole.upper()}",
            text_color=("#344054", "#E2E8F0"),
        ).pack(anchor="w", padx=20, pady=4)
    ctk.CTkLabel(list_card, text="", height=8).pack()


# ---------------- START APPLICATION ----------------

show_login()

app.mainloop()