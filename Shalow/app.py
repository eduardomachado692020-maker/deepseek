# -*- coding: utf-8 -*-
"""
Stella Vision (Shalow) — by Stella Solutions
Single-file Flask app with SQLite, auth, audit, dashboard, products, sales, RMA.
Run:
  pip install -r requirements.txt
  python app.py
Then visit http://127.0.0.1:5000, complete setup, and (optionally) hit /dev/seed
"""

import os, json, hashlib, functools, datetime, random, sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify
from dateutil.relativedelta import relativedelta

APP_NAME = "Stella Vision — Stella Solutions"
DB_PATH = os.path.join(os.path.dirname(__file__), "shalow.db")
SETUP_FLAG = os.path.join(os.path.dirname(__file__), ".setup_done")

# ---------------- Database helpers ----------------
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript('''
    PRAGMA foreign_keys=ON;
    PRAGMA journal_mode=WAL;

    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      pw_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','user')),
      active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS categories(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE NOT NULL,
      description TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS products(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      model TEXT,
      capacity TEXT,
      category_id INTEGER,
      cost_base REAL DEFAULT 0,
      price_list REAL DEFAULT 0,
      min_stock INTEGER DEFAULT 0,
      active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (category_id) REFERENCES categories(id)
    );

    CREATE TABLE IF NOT EXISTS stock_movements(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      product_id INTEGER NOT NULL,
      qty INTEGER NOT NULL,
      type TEXT NOT NULL CHECK(type IN ('in','out','adjust')),
      note TEXT,
      user_id INTEGER,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (product_id) REFERENCES products(id),
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS sales(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sale_number TEXT UNIQUE,
      sold_at DATETIME NOT NULL,
      city TEXT NOT NULL,
      vendor_id INTEGER,
      customer_name TEXT,
      total_amount REAL DEFAULT 0,
      discount_amount REAL DEFAULT 0,
      final_amount REAL DEFAULT 0,
      include_in_reports INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (vendor_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS sale_items(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sale_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      qty INTEGER NOT NULL,
      price_unit REAL NOT NULL,
      discount_value REAL DEFAULT 0,
      discount_pct REAL DEFAULT 0,
      cost_snapshot REAL DEFAULT 0,
      total_item REAL DEFAULT 0,
      FOREIGN KEY (sale_id) REFERENCES sales(id) ON DELETE CASCADE,
      FOREIGN KEY (product_id) REFERENCES products(id)
    );

    CREATE TABLE IF NOT EXISTS rma(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      rma_number TEXT UNIQUE,
      sale_item_id INTEGER NOT NULL,
      customer_name TEXT,
      customer_contact TEXT,
      issue_description TEXT,
      status TEXT DEFAULT 'aberto' CHECK(status IN ('aberto','em_analise','aprovado','rejeitado','concluido')),
      solution_description TEXT,
      created_by INTEGER,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (sale_item_id) REFERENCES sale_items(id),
      FOREIGN KEY (created_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS audit_log(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      action TEXT NOT NULL,
      table_name TEXT,
      record_id INTEGER,
      old_values TEXT,
      new_values TEXT,
      ip_address TEXT,
      user_agent TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    CREATE INDEX IF NOT EXISTS idx_sales_date ON sales(sold_at);
    CREATE INDEX IF NOT EXISTS idx_sales_city ON sales(city);
    CREATE INDEX IF NOT EXISTS idx_sales_vendor ON sales(vendor_id);
    CREATE INDEX IF NOT EXISTS idx_sale_items_product ON sale_items(product_id);
    CREATE INDEX IF NOT EXISTS idx_stock_movements_product ON stock_movements(product_id);
    CREATE INDEX IF NOT EXISTS idx_products_category ON products(category_id);
    ''')
    conn.commit()
    conn.close()

def pw_hash(pw: str) -> str:
    return hashlib.sha256(pw.encode('utf-8')).hexdigest()

def query_db(conn, sql, params=()):
    cur = conn.execute(sql, params)
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]

def parse_date(date_str):
    try:
        return datetime.datetime.strptime(date_str, '%Y-%m-%d').date()
    except Exception:
        return None

def first_day_for_period(d: datetime.date):
    if d.day >= 12:
        return d.replace(day=12)
    prev = d - relativedelta(months=1)
    return prev.replace(day=12)

# ---------------- Flask app ----------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))

def log_audit(action, table_name=None, record_id=None, old_values=None, new_values=None):
    try:
        conn = get_db()
        conn.execute(
            '''
            INSERT INTO audit_log (user_id, action, table_name, record_id, old_values, new_values, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (
                session.get('uid'),
                action,
                table_name,
                record_id,
                json.dumps(old_values) if old_values else None,
                json.dumps(new_values) if new_values else None,
                request.remote_addr,
                request.headers.get('User-Agent')
            )
        )
        conn.commit()
        conn.close()
    except Exception:
        pass

import typing  # just to keep imports balanced
from flask import request

def require_login(f):
    @functools.wraps(f)
    def deco(*args, **kwargs):
        if not session.get('uid'):
            flash('Faça login para continuar.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return deco

def require_admin(f):
    @functools.wraps(f)
    def deco(*args, **kwargs):
        if session.get('role') != 'admin':
            abort(403)
        return f(*args, **kwargs)
    return deco

@app.before_request
def ensure_setup():
    allowed = {'setup', 'setup_post', 'static', 'login'}
    if request.endpoint not in allowed and not os.path.exists(SETUP_FLAG):
        return redirect(url_for('setup'))

# ---------------- Auth + Setup ----------------
@app.route('/setup', methods=['GET'])
def setup():
    if os.path.exists(SETUP_FLAG):
        return redirect(url_for('login'))
    return render_template('setup.html', app_name=APP_NAME)

@app.route('/setup', methods=['POST'])
def setup_post():
    if os.path.exists(SETUP_FLAG):
        return redirect(url_for('login'))
    name = (request.form.get('name') or '').strip()
    email = (request.form.get('email') or '').strip().lower()
    password = (request.form.get('password') or '').strip()
    if not (name and email and password):
        flash('Preencha todos os campos.', 'error')
        return redirect(url_for('setup'))
    conn = get_db()
    try:
        conn.execute('INSERT INTO users(name,email,pw_hash,role) VALUES (?,?,?,?)',
                     (name, email, pw_hash(password), 'admin'))
        conn.commit()
        with open(SETUP_FLAG, 'w', encoding='utf-8') as f:
            f.write('ok')
        flash('Admin criado. Faça login.', 'success')
        return redirect(url_for('login'))
    except sqlite3.IntegrityError:
        flash('E-mail já existe.', 'error')
        return redirect(url_for('setup'))
    finally:
        conn.close()

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        password = (request.form.get('password') or '').strip()
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE email=? AND active=1', (email,)).fetchone()
        conn.close()
        if user and user['pw_hash'] == pw_hash(password):
            session['uid'] = user['id']
            session['name'] = user['name']
            session['role'] = user['role']
            session['email'] = user['email']
            log_audit('login')
            return redirect(url_for('dashboard'))
        flash('Credenciais inválidas.', 'error')
    return render_template('login.html', app_name=APP_NAME)

@app.route('/logout')
def logout():
    log_audit('logout')
    session.clear()
    return redirect(url_for('login'))

# ---------------- Dashboard helpers ----------------
def get_date_range():
    today = datetime.date.today()
    start = parse_date(request.args.get('start')) or first_day_for_period(today)
    end = parse_date(request.args.get('end')) or today
    return start, end

def calculate_metrics(conn, start_date, end_date, include_rma=True):
    include_clause = "" if include_rma else " AND s.include_in_reports=1"
    params = (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat())
    sales = query_db(conn, f'''
        SELECT 
          SUM(si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) AS revenue,
          SUM((si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) - (si.qty*COALESCE(si.cost_snapshot,0))) AS profit
        FROM sale_items si
        JOIN sales s ON s.id=si.sale_id
        WHERE s.sold_at>=? AND s.sold_at<? {include_clause}
    ''', params)
    rev = sales[0]['revenue'] or 0
    prof = sales[0]['profit'] or 0

    stock = query_db(conn, '''
      SELECT 
        SUM(sm.qty*p.cost_base) AS stock_cost,
        SUM(sm.qty*p.price_list) AS stock_value
      FROM (
        SELECT product_id, SUM(CASE WHEN type='in' THEN qty WHEN type='out' THEN -qty ELSE qty END) AS qty
        FROM stock_movements GROUP BY product_id
      ) sm
      JOIN products p ON p.id=sm.product_id
      WHERE sm.qty>0 AND p.active=1
    ''')
    stock_cost = stock[0]['stock_cost'] or 0
    stock_value = stock[0]['stock_value'] or 0

    other = query_db(conn, f'''
      SELECT COUNT(DISTINCT s.id) AS sales_count, COUNT(DISTINCT s.city) AS cities_count
      FROM sales s WHERE s.sold_at>=? AND s.sold_at<? {include_clause}
    ''', params)
    sales_count = other[0]['sales_count'] or 0
    cities_count = other[0]['cities_count'] or 0

    avg_margin = (prof/rev*100) if rev>0 else 0
    return {
        "faturamento": round(rev,2),
        "lucro_liquido": round(prof,2),
        "estoque_compra": round(stock_cost,2),
        "estoque_venda": round(stock_value,2),
        "numero_vendas": sales_count,
        "cidades_vendidas": cities_count,
        "margem_media": round(avg_margin,2),
    }

def get_sales_trend(conn, start_date, end_date, include_rma=True):
    include_clause = "" if include_rma else " AND s.include_in_reports=1"
    params = (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat())
    return query_db(conn, f'''
      SELECT DATE(s.sold_at) AS date,
        SUM(si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) AS revenue,
        SUM((si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) - (si.qty*COALESCE(si.cost_snapshot,0))) AS profit
      FROM sale_items si JOIN sales s ON s.id=si.sale_id
      WHERE s.sold_at>=? AND s.sold_at<? {include_clause}
      GROUP BY DATE(s.sold_at) ORDER BY date
    ''', params)

def get_city_performance(conn, start_date, end_date):
    params = (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat())
    return query_db(conn, '''
      SELECT s.city,
        SUM(si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) AS revenue,
        SUM((si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) - (si.qty*COALESCE(si.cost_snapshot,0))) AS profit
      FROM sale_items si JOIN sales s ON s.id=si.sale_id
      WHERE s.sold_at>=? AND s.sold_at<? GROUP BY s.city ORDER BY revenue DESC
    ''', params)

def get_category_performance(conn, start_date, end_date):
    params = (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat())
    return query_db(conn, '''
      SELECT COALESCE(c.name,'Sem Categoria') AS category,
        SUM(si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) AS revenue,
        SUM((si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) - (si.qty*COALESCE(si.cost_snapshot,0))) AS profit
      FROM sale_items si
      JOIN sales s ON s.id=si.sale_id
      JOIN products p ON p.id=si.product_id
      LEFT JOIN categories c ON c.id=p.category_id
      WHERE s.sold_at>=? AND s.sold_at<?
      GROUP BY COALESCE(c.name,'Sem Categoria') ORDER BY revenue DESC
    ''', params)

def get_top_products(conn, start_date, end_date):
    params = (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat())
    return query_db(conn, '''
      SELECT p.name,
             COALESCE(p.model,'') || ' ' || COALESCE(p.capacity,'') AS sku,
             COALESCE(c.name,'Sem Categoria') AS category,
             SUM(si.qty) AS quantity,
             SUM(si.qty*si.price_unit - COALESCE(si.discount_value,0) - (si.qty*si.price_unit*COALESCE(si.discount_pct,0)/100)) AS revenue
      FROM sale_items si
      JOIN sales s ON s.id=si.sale_id
      JOIN products p ON p.id=si.product_id
      LEFT JOIN categories c ON c.id=p.category_id
      WHERE s.sold_at>=? AND s.sold_at<?
      GROUP BY p.id,p.name,sku,category
      ORDER BY quantity DESC, revenue DESC
      LIMIT 10
    ''', params)

def get_no_sales_alerts(conn, days=10):
    return query_db(conn, '''
      WITH last_sales AS (
          SELECT p.id, MAX(s.sold_at) AS last_sale
          FROM products p
          LEFT JOIN sale_items si ON si.product_id=p.id
          LEFT JOIN sales s ON s.id=si.sale_id
          GROUP BY p.id
      )
      SELECT p.id, p.name, p.model, p.capacity, COALESCE(c.name,'Sem Categoria') AS category,
             last_sales.last_sale AS last_sale_date
      FROM products p
      LEFT JOIN categories c ON c.id=p.category_id
      LEFT JOIN last_sales ON last_sales.id=p.id
      WHERE p.active=1 AND (last_sales.last_sale IS NULL OR (JULIANDAY('now') - JULIANDAY(last_sales.last_sale)) > ?)
      ORDER BY last_sale_date NULLS LAST
    ''', (days,))


def get_low_stock_alerts(conn):
    return query_db(conn, '''
      SELECT p.id, p.name, p.model, p.capacity, COALESCE(c.name,'Sem Categoria') AS category,
             p.min_stock,
             COALESCE(sm.qty,0) AS current_stock
      FROM products p
      LEFT JOIN (
        SELECT product_id, SUM(CASE WHEN type='in' THEN qty WHEN type='out' THEN -qty ELSE qty END) AS qty
        FROM stock_movements GROUP BY product_id
      ) sm ON sm.product_id = p.id
      LEFT JOIN categories c ON c.id=p.category_id
      WHERE p.active=1 AND p.min_stock>0 AND COALESCE(sm.qty,0) <= p.min_stock
      ORDER BY current_stock ASC
    ''')

# ---------------- Routes ----------------
@app.route('/')
def index():
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
@require_login
def dashboard():
    start_date, end_date = get_date_range()
    include_rma = request.args.get('include_rma','true').lower() == 'true'
    conn = get_db()
    try:
        metrics = calculate_metrics(conn, start_date, end_date, include_rma)
        sales_trend = get_sales_trend(conn, start_date, end_date, include_rma)
        city_perf = get_city_performance(conn, start_date, end_date)
        cat_perf = get_category_performance(conn, start_date, end_date)
        top_products = get_top_products(conn, start_date, end_date)
        no_sales = get_no_sales_alerts(conn)
        low_stock = get_low_stock_alerts(conn)
        return render_template('dashboard.html',
                               app_name=APP_NAME,
                               metrics=metrics,
                               sales_trend=json.dumps(sales_trend),
                               city_performance=json.dumps(city_perf),
                               category_performance=json.dumps(cat_perf),
                               top_products=json.dumps(top_products),
                               no_sales_alerts=no_sales,
                               low_stock_alerts=low_stock,
                               start_date=start_date,
                               end_date=end_date,
                               include_rma=include_rma)
    finally:
        conn.close()

@app.route('/products')
@require_login
def products():
    conn = get_db()
    data = query_db(conn, '''
      SELECT p.*, c.name AS category_name,
             COALESCE((SELECT SUM(CASE WHEN type='in' THEN qty WHEN type='out' THEN -qty ELSE qty END)
                       FROM stock_movements WHERE product_id=p.id),0) AS current_stock
      FROM products p
      LEFT JOIN categories c ON c.id=p.category_id
      ORDER BY p.name
    ''')
    conn.close()
    return render_template('products.html', products=data, app_name=APP_NAME)

@app.route('/sales')
@require_login
def sales():
    start_date, end_date = get_date_range()
    conn = get_db()
    data = query_db(conn, '''
      SELECT s.*, u.name AS vendor_name,
             COUNT(si.id) AS items_count,
             COALESCE(SUM(si.qty*si.price_unit),0) AS total_amount
      FROM sales s
      LEFT JOIN users u ON u.id=s.vendor_id
      LEFT JOIN sale_items si ON si.sale_id = s.id
      WHERE s.sold_at>=? AND s.sold_at<?
      GROUP BY s.id ORDER BY s.sold_at DESC
    ''', (start_date.isoformat(), (end_date + datetime.timedelta(days=1)).isoformat()))
    conn.close()
    return render_template('sales.html', sales=data, app_name=APP_NAME, start_date=start_date, end_date=end_date)

@app.route('/rma')
@require_login
def rma_list():
    conn = get_db()
    data = query_db(conn, '''
      SELECT r.*, u.name AS created_by_name,
             p.name AS product_name, p.model, p.capacity
      FROM rma r
      LEFT JOIN users u ON u.id=r.created_by
      LEFT JOIN sale_items si ON si.id=r.sale_item_id
      LEFT JOIN products p ON p.id=si.product_id
      ORDER BY r.created_at DESC
    ''')
    conn.close()
    return render_template('rma.html', rma_list=data, app_name=APP_NAME)

@app.route('/audit')
@require_login
@require_admin
def audit_log():
    conn = get_db()
    data = query_db(conn, '''
      SELECT a.*, u.name AS user_name
      FROM audit_log a LEFT JOIN users u ON u.id=a.user_id
      ORDER BY a.created_at DESC LIMIT 200
    ''')
    conn.close()
    return render_template('audit.html', audit_log=data, app_name=APP_NAME)

# ----------- JSON APIs -----------
@app.route('/api/dashboard/metrics')
@require_login
def api_metrics():
    start_date, end_date = get_date_range()
    include_rma = request.args.get('include_rma','true').lower() == 'true'
    conn = get_db()
    data = calculate_metrics(conn, start_date, end_date, include_rma)
    conn.close()
    return jsonify(data)

@app.route('/api/sales/trend')
@require_login
def api_trend():
    start_date, end_date = get_date_range()
    include_rma = request.args.get('include_rma','true').lower() == 'true'
    conn = get_db()
    data = get_sales_trend(conn, start_date, end_date, include_rma)
    conn.close()
    return jsonify(data)

# ----------- Dev seed -----------
@app.route('/dev/seed')
@require_login
@require_admin
def dev_seed():
    conn = get_db()
    try:
      # categories
      cats = [
        ('Smartphones','Telefones inteligentes'),
        ('Tablets','Tablets e iPads'),
        ('Notebooks','Computadores portáteis'),
        ('Acessórios','Capas, fones, cabos'),
        ('Games','Consoles e jogos')
      ]
      for n,d in cats:
        conn.execute('INSERT OR IGNORE INTO categories(name,description) VALUES (?,?)', (n,d))

      # products
      cur = conn.execute('SELECT id,name FROM categories')
      cmap = {row['name']: row['id'] for row in cur.fetchall()}
      prods = [
        ('iPhone 15 Pro','A3102','128GB','Smartphones', 4500,6999,5),
        ('Galaxy S24','SM-S921','256GB','Smartphones', 3200,4999,8),
        ('iPad Air','A2589','64GB','Tablets', 2800,4299,4),
        ('MacBook Air','MGN63','256GB','Notebooks', 5500,8999,3),
        ('PlayStation 5','CFI-1216A','825GB','Games', 3500,4499,6),
        ('Nintendo Switch','HAC-001','32GB','Games', 1800,2399,10),
        ('Capa iPhone Silicone','MLY03','Universal','Acessórios', 45,149,20),
        ('Fone Bluetooth','WB-2024','Padrão','Acessórios', 80,199,15)
      ]
      for n,m,c,cat,cost,price,min_s in prods:
        conn.execute('''
          INSERT INTO products(name,model,capacity,category_id,cost_base,price_list,min_stock)
          VALUES (?,?,?,?,?,?,?)
        ''', (n,m,c,cmap[cat],cost,price,min_s))

      # stock in
      pids = [r['id'] for r in conn.execute('SELECT id FROM products')]
      for pid in pids:
        conn.execute('INSERT INTO stock_movements(product_id,qty,type,note) VALUES (?,?,?,?)',
                     (pid, 40, 'in', 'Estoque inicial'))

      # sellers
      sellers = [
        ('João Silva','joao@empresa.com','vendedor123'),
        ('Maria Santos','maria@empresa.com','vendedor123'),
        ('Pedro Oliveira','pedro@empresa.com','vendedor123')
      ]
      for n,e,p in sellers:
        conn.execute('INSERT OR IGNORE INTO users(name,email,pw_hash,role) VALUES (?,?,?,?)',
                     (n,e,pw_hash(p),'user'))
      vendor_ids = [r['id'] for r in conn.execute('SELECT id FROM users WHERE role="user"')]
      cities = ['São Paulo','Rio de Janeiro','Belo Horizonte','Porto Alegre','Curitiba','Salvador']

      # sales + items
      import random, datetime as dt
      for i in range(150):
        day = dt.date.today() - dt.timedelta(days=random.randint(0,90))
        tm = dt.time(random.randint(8,20), random.randint(0,59))
        sold_at = dt.datetime.combine(day, tm).isoformat()
        conn.execute('''
          INSERT INTO sales (sale_number, sold_at, city, vendor_id, customer_name, total_amount, final_amount)
          VALUES (?,?,?,?,?,?,?)
        ''', (f'V{1000+i}', sold_at, random.choice(cities), random.choice(vendor_ids), f'Cliente {i+1}', 0,0))
        sale_id = conn.execute('SELECT last_insert_rowid()').fetchone()[0]

        total_sale = 0.0
        for _ in range(random.randint(1,4)):
          pr = conn.execute('SELECT id,cost_base,price_list FROM products ORDER BY RANDOM() LIMIT 1').fetchone()
          qty = random.randint(1,3)
          price = pr['price_list'] * random.uniform(0.85, 1.0)
          disc_pct = random.choice([0,0,0,5,10])
          item_total = qty*price*(1 - disc_pct/100.0)
          total_sale += item_total
          conn.execute('''
            INSERT INTO sale_items(sale_id,product_id,qty,price_unit,discount_pct,cost_snapshot,total_item)
            VALUES (?,?,?,?,?,?,?)
          ''', (sale_id, pr['id'], qty, price, disc_pct, pr['cost_base'], item_total))
          conn.execute('INSERT INTO stock_movements(product_id,qty,type,note) VALUES (?,?,?,?)',
                       (pr['id'], qty, 'out', f'Venda {sale_id}'))
        conn.execute('UPDATE sales SET total_amount=?, final_amount=? WHERE id=?',
                     (total_sale, total_sale, sale_id))

      conn.commit()
      flash('Seed criada com sucesso!', 'success')
    except Exception as e:
      conn.rollback()
      flash(f'Erro no seed: {e}', 'error')
    finally:
      conn.close()
    return redirect(url_for('dashboard'))

# ---------------- Main ----------------
if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)
