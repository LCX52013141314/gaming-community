# -*- coding: utf-8 -*-
"""游戏社区后端服务器 - Flask + SQLite/PostgreSQL"""
import os, json, time, hashlib, uuid, base64
from flask import Flask, request, jsonify, send_from_directory, g

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE, "community.db")
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 自动检测数据库：有 DATABASE_URL 用 PostgreSQL（云部署），否则用 SQLite（本地）
DATABASE_URL = os.environ.get("DATABASE_URL", "")
if DATABASE_URL:
    # Render 的 PostgreSQL URL 以 postgres:// 开头，psycopg2 需要 postgresql://
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    import psycopg2
    import psycopg2.extras
    DB_TYPE = "postgres"
else:
    import sqlite3
    DB_TYPE = "sqlite"

PH = "%s" if DB_TYPE == "postgres" else "?"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# ============ 数据库 ============
def get_db():
    if "db" not in g:
        if DB_TYPE == "postgres":
            g.db = psycopg2.connect(DATABASE_URL)
            g.db.autocommit = True
        else:
            g.db = sqlite3.connect(DB_PATH)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA journal_mode=WAL")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db: db.close()

def query(db, sql, args=(), one=False):
    """统一查询：返回字典列表或单个字典"""
    sql = sql.replace("?", PH)
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor) if DB_TYPE == "postgres" else db.cursor()
    cur.execute(sql, args)
    cols = [d[0] for d in cur.description] if cur.description else []
    rows = cur.fetchall()
    cur.close()
    if DB_TYPE == "postgres":
        result = [dict(r) for r in rows]
    else:
        result = [dict(zip(cols, r)) for r in rows]
    return (result[0] if result else None) if one else result

def execute(db, sql, args=()):
    sql = sql.replace("?", PH)
    cur = db.cursor()
    cur.execute(sql, args)
    db.commit()
    cur.close()

def init_db():
    if DB_TYPE == "postgres":
        db = psycopg2.connect(DATABASE_URL)
        db.autocommit = True
    else:
        db = sqlite3.connect(DB_PATH)
    statements = [
        """CREATE TABLE IF NOT EXISTS users(
            id TEXT PRIMARY KEY, username TEXT UNIQUE, password TEXT,
            avatar TEXT DEFAULT '', bio TEXT DEFAULT '', banned INTEGER DEFAULT 0,
            created_at INTEGER)""",
        """CREATE TABLE IF NOT EXISTS channels(
            id TEXT PRIMARY KEY, name TEXT, description TEXT DEFAULT '',
            avatar TEXT DEFAULT '', creator_id TEXT, code TEXT UNIQUE,
            rules TEXT DEFAULT '', created_at INTEGER)""",
        """CREATE TABLE IF NOT EXISTS members(
            channel_id TEXT, user_id TEXT, role TEXT DEFAULT 'member',
            points INTEGER DEFAULT 0, warnings INTEGER DEFAULT 0,
            status TEXT DEFAULT 'active', joined_at INTEGER,
            PRIMARY KEY(channel_id,user_id))""",
        """CREATE TABLE IF NOT EXISTS posts(
            id TEXT PRIMARY KEY, channel_id TEXT, author_id TEXT,
            content TEXT, image TEXT DEFAULT '', post_type TEXT DEFAULT 'post',
            status TEXT DEFAULT 'pending', task_id TEXT DEFAULT '',
            reject_reason TEXT DEFAULT '', created_at INTEGER)""",
        """CREATE TABLE IF NOT EXISTS tasks(
            id TEXT PRIMARY KEY, channel_id TEXT, creator_id TEXT,
            title TEXT, description TEXT, points INTEGER DEFAULT 0,
            status TEXT DEFAULT 'active', created_at INTEGER)""",
        """CREATE TABLE IF NOT EXISTS shop_items(
            id TEXT PRIMARY KEY, channel_id TEXT, name TEXT,
            description TEXT DEFAULT '', points_cost INTEGER DEFAULT 0,
            image TEXT DEFAULT '', stock INTEGER DEFAULT -1, created_at INTEGER)""",
        """CREATE TABLE IF NOT EXISTS redemptions(
            id TEXT PRIMARY KEY, item_id TEXT, channel_id TEXT, user_id TEXT,
            status TEXT DEFAULT 'pending', created_at INTEGER)""",
    ]
    for stmt in statements:
        db.execute(stmt)
    db.commit()
    db.close()

# ============ 工具 ============
def md5(s): return hashlib.md5(s.encode()).hexdigest()
def now(): return int(time.time())
def new_id(): return uuid.uuid4().hex[:12]

def auth_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not token:
            return jsonify({"error": "未登录"}), 401
        db = get_db()
        parts = token.split(".")
        if len(parts) != 2: return jsonify({"error": "token无效"}), 401
        user = query(db, "SELECT * FROM users WHERE id=?", (parts[0],), one=True)
        if not user or user["banned"]:
            return jsonify({"error": "账号不存在或已封禁"}), 401
        expected = md5(user["id"] + user["password"] + "gamesalt2024")
        if parts[1] != expected:
            return jsonify({"error": "登录已过期"}), 401
        g.user = user
        return f(*args, **kwargs)
    return wrapper

def get_member(db, channel_id, user_id):
    return query(db, "SELECT * FROM members WHERE channel_id=? AND user_id=?",
                 (channel_id, user_id), one=True)

def require_admin(db, channel_id, user_id):
    m = get_member(db, channel_id, user_id)
    if not m or m["status"] != "active": return None, ("你不在此频道", 403)
    if m["role"] not in ("creator", "admin"): return None, ("需要管理员权限", 403)
    return m, None

# ============ 用户 ============
@app.route("/api/register", methods=["POST"])
def register():
    d = request.json or {}
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    if len(username) < 2 or len(username) > 20:
        return jsonify({"error": "用户名长度2-20位"}), 400
    if len(password) < 4:
        return jsonify({"error": "密码至少4位"}), 400
    db = get_db()
    if query(db, "SELECT 1 FROM users WHERE username=?", (username,), one=True):
        return jsonify({"error": "用户名已被注册"}), 400
    uid = new_id()
    pwd = md5(password)
    execute(db, "INSERT INTO users(id,username,password,created_at) VALUES(?,?,?,?)",
            (uid, username, pwd, now()))
    token = uid + "." + md5(uid + pwd + "gamesalt2024")
    return jsonify({"token": token, "user": {"id": uid, "username": username, "avatar": "", "bio": ""}})

@app.route("/api/login", methods=["POST"])
def login():
    d = request.json or {}
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    db = get_db()
    user = query(db, "SELECT * FROM users WHERE username=?", (username,), one=True)
    if not user or user["password"] != md5(password):
        return jsonify({"error": "用户名或密码错误"}), 401
    if user["banned"]:
        return jsonify({"error": "账号已被封禁"}), 403
    token = user["id"] + "." + md5(user["id"] + user["password"] + "gamesalt2024")
    return jsonify({"token": token, "user": {
        "id": user["id"], "username": user["username"],
        "avatar": user["avatar"], "bio": user["bio"]}})

@app.route("/api/user/profile", methods=["POST"])
@auth_required
def update_profile():
    d = request.json or {}
    db = get_db()
    avatar = d.get("avatar", g.user["avatar"])
    bio = d.get("bio", g.user["bio"])
    execute(db, "UPDATE users SET avatar=?, bio=? WHERE id=?", (avatar, bio, g.user["id"]))
    return jsonify({"ok": True})

# ============ 频道 ============
@app.route("/api/channels", methods=["GET"])
@auth_required
def list_channels():
    db = get_db()
    mine = query(db, """SELECT c.*, m.role, m.points FROM channels c
        JOIN members m ON c.id=m.channel_id WHERE m.user_id=? AND m.status='active'
        ORDER BY m.joined_at DESC""", (g.user["id"],))
    all_ch = query(db, """SELECT c.*, (SELECT COUNT(*) FROM members WHERE channel_id=c.id AND status='active') as member_count
        FROM channels c WHERE c.id NOT IN
        (SELECT channel_id FROM members WHERE user_id=? AND status='active')
        ORDER BY member_count DESC LIMIT 20""", (g.user["id"],))
    return jsonify({"mine": mine, "discover": all_ch})

@app.route("/api/channels", methods=["POST"])
@auth_required
def create_channel():
    d = request.json or {}
    name = (d.get("name") or "").strip()
    if not name or len(name) > 30:
        return jsonify({"error": "频道名称1-30字"}), 400
    db = get_db()
    cid = new_id()
    code = new_id()[:8].upper()
    execute(db, """INSERT INTO channels(id,name,description,avatar,creator_id,code,rules,created_at)
        VALUES(?,?,?,?,?,?,?,?)""", (cid, name, d.get("description", ""), d.get("avatar", ""),
        g.user["id"], code, d.get("rules", ""), now()))
    execute(db, """INSERT INTO members(channel_id,user_id,role,points,joined_at)
        VALUES(?,?,?,0,?)""", (cid, g.user["id"], "creator", now()))
    return jsonify({"id": cid, "code": code})

@app.route("/api/channels/<cid>", methods=["GET"])
@auth_required
def channel_detail(cid):
    db = get_db()
    ch = query(db, "SELECT * FROM channels WHERE id=?", (cid,), one=True)
    if not ch: return jsonify({"error": "频道不存在"}), 404
    m = get_member(db, cid, g.user["id"])
    ch["my_role"] = m["role"] if m and m["status"] == "active" else None
    ch["my_points"] = m["points"] if m else 0
    ch["my_warnings"] = m["warnings"] if m else 0
    cnt = query(db, "SELECT COUNT(*) as c FROM members WHERE channel_id=? AND status='active'", (cid,), one=True)
    ch["member_count"] = cnt["c"] if cnt else 0
    return jsonify(ch)

@app.route("/api/channels/join", methods=["POST"])
@auth_required
def join_channel():
    d = request.json or {}
    code = (d.get("code") or "").strip().upper()
    db = get_db()
    ch = query(db, "SELECT * FROM channels WHERE code=?", (code,), one=True)
    if not ch: return jsonify({"error": "邀请码无效"}), 404
    existing = get_member(db, ch["id"], g.user["id"])
    if existing:
        if existing["status"] == "kicked":
            execute(db, "UPDATE members SET status='active', warnings=0 WHERE channel_id=? AND user_id=?",
                    (ch["id"], g.user["id"]))
            return jsonify({"ok": True, "channel_id": ch["id"]})
        return jsonify({"error": "你已经在此频道中"}), 400
    execute(db, """INSERT INTO members(channel_id,user_id,role,points,joined_at)
        VALUES(?,?,?,?,?)""", (ch["id"], g.user["id"], "member", 0, now()))
    return jsonify({"ok": True, "channel_id": ch["id"]})

@app.route("/api/channels/<cid>/members", methods=["GET"])
@auth_required
def list_members(cid):
    db = get_db()
    members = query(db, """SELECT m.*, u.username, u.avatar FROM members m
        JOIN users u ON m.user_id=u.id WHERE m.channel_id=? AND m.status='active'
        ORDER BY CASE m.role WHEN 'creator' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, m.points DESC""",
        (cid,))
    return jsonify(members)

@app.route("/api/channels/<cid>/members/<uid>/role", methods=["POST"])
@auth_required
def set_role(cid, uid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    if me["role"] != "creator":
        return jsonify({"error": "只有创建者可以设置管理员"}), 403
    d = request.json or {}
    role = d.get("role", "member")
    if role not in ("admin", "member"):
        return jsonify({"error": "角色无效"}), 400
    target = get_member(db, cid, uid)
    if not target or target["role"] == "creator":
        return jsonify({"error": "无法操作创建者"}), 400
    execute(db, "UPDATE members SET role=? WHERE channel_id=? AND user_id=?", (role, cid, uid))
    return jsonify({"ok": True})

@app.route("/api/channels/<cid>/members/<uid>/warn", methods=["POST"])
@auth_required
def warn_member(cid, uid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    target = get_member(db, cid, uid)
    if not target or target["role"] == "creator":
        return jsonify({"error": "无法操作"}), 400
    new_warn = target["warnings"] + 1
    if new_warn >= 3:
        execute(db, "UPDATE members SET warnings=?, status='kicked' WHERE channel_id=? AND user_id=?",
                (new_warn, cid, uid))
        return jsonify({"ok": True, "kicked": True, "warnings": new_warn,
                        "msg": "该成员已被警告3次，自动清退出频道"})
    execute(db, "UPDATE members SET warnings=? WHERE channel_id=? AND user_id=?",
            (new_warn, cid, uid))
    return jsonify({"ok": True, "kicked": False, "warnings": new_warn})

@app.route("/api/channels/<cid>/members/<uid>/kick", methods=["POST"])
@auth_required
def kick_member(cid, uid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    target = get_member(db, cid, uid)
    if not target or target["role"] == "creator":
        return jsonify({"error": "无法操作创建者"}), 400
    execute(db, "UPDATE members SET status='kicked' WHERE channel_id=? AND user_id=?", (cid, uid))
    return jsonify({"ok": True})

@app.route("/api/channels/<cid>/settings", methods=["POST"])
@auth_required
def update_channel(cid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    d = request.json or {}
    fields, vals = [], []
    for k in ("name", "description", "avatar", "rules"):
        if k in d:
            fields.append(k + "=?")
            vals.append(d[k])
    if fields:
        vals.append(cid)
        execute(db, "UPDATE channels SET " + ",".join(fields) + " WHERE id=?", vals)
    return jsonify({"ok": True})

# ============ 帖子 ============
@app.route("/api/channels/<cid>/posts", methods=["GET"])
@auth_required
def list_posts(cid):
    db = get_db()
    status = request.args.get("status", "approved")
    m = get_member(db, cid, g.user["id"])
    is_admin = m and m["role"] in ("creator", "admin")
    if status == "pending" and not is_admin:
        return jsonify({"error": "无权查看待审核帖子"}), 403
    posts = query(db, """SELECT p.*, u.username, u.avatar as user_avatar FROM posts p
        JOIN users u ON p.author_id=u.id WHERE p.channel_id=? AND p.status=?
        ORDER BY p.created_at DESC LIMIT 100""", (cid, status))
    return jsonify(posts)

@app.route("/api/channels/<cid>/posts", methods=["POST"])
@auth_required
def create_post(cid):
    db = get_db()
    m = get_member(db, cid, g.user["id"])
    if not m or m["status"] != "active":
        return jsonify({"error": "请先加入频道"}), 403
    d = request.json or {}
    content = (d.get("content") or "").strip()
    image = d.get("image", "")
    post_type = d.get("post_type", "post")
    task_id = d.get("task_id", "")
    if not content and not image:
        return jsonify({"error": "帖子内容不能为空"}), 400
    pid = new_id()
    status = "approved" if m["role"] in ("creator", "admin") else "pending"
    execute(db, """INSERT INTO posts(id,channel_id,author_id,content,image,post_type,task_id,status,created_at)
        VALUES(?,?,?,?,?,?,?,?,?)""", (pid, cid, g.user["id"], content, image, post_type, task_id, status, now()))
    return jsonify({"id": pid, "status": status})

@app.route("/api/posts/<pid>/review", methods=["POST"])
@auth_required
def review_post(pid):
    d = request.json or {}
    action = d.get("action")
    db = get_db()
    post = query(db, "SELECT * FROM posts WHERE id=?", (pid,), one=True)
    if not post: return jsonify({"error": "帖子不存在"}), 404
    me, err = require_admin(db, post["channel_id"], g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    if action == "approve":
        execute(db, "UPDATE posts SET status='approved', reject_reason='' WHERE id=?", (pid,))
        if post["task_id"]:
            task = query(db, "SELECT * FROM tasks WHERE id=?", (post["task_id"],), one=True)
            if task and task["status"] == "active":
                execute(db, "UPDATE members SET points=points+? WHERE channel_id=? AND user_id=?",
                        (task["points"], post["channel_id"], post["author_id"]))
                execute(db, "UPDATE tasks SET status='done' WHERE id=?", (post["task_id"],))
        return jsonify({"ok": True})
    elif action == "reject":
        reason = d.get("reason", "内容违规")
        execute(db, "UPDATE posts SET status='rejected', reject_reason=? WHERE id=?", (reason, pid))
        return jsonify({"ok": True})
    return jsonify({"error": "无效操作"}), 400

# ============ 任务 ============
@app.route("/api/channels/<cid>/tasks", methods=["GET"])
@auth_required
def list_tasks(cid):
    db = get_db()
    tasks = query(db, """SELECT t.*, u.username FROM tasks t
        JOIN users u ON t.creator_id=u.id WHERE t.channel_id=?
        ORDER BY t.created_at DESC LIMIT 100""", (cid,))
    for t in tasks:
        sub = query(db, "SELECT * FROM posts WHERE task_id=? AND author_id=?",
                    (t["id"], g.user["id"]), one=True)
        t["my_submission"] = sub
    return jsonify(tasks)

@app.route("/api/channels/<cid>/tasks", methods=["POST"])
@auth_required
def create_task(cid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    d = request.json or {}
    title = (d.get("title") or "").strip()
    if not title: return jsonify({"error": "任务标题不能为空"}), 400
    points = int(d.get("points", 0))
    if points <= 0: return jsonify({"error": "积分必须大于0"}), 400
    tid = new_id()
    execute(db, """INSERT INTO tasks(id,channel_id,creator_id,title,description,points,created_at)
        VALUES(?,?,?,?,?,?,?)""", (tid, cid, g.user["id"], title, d.get("description", ""), points, now()))
    return jsonify({"id": tid})

@app.route("/api/tasks/<tid>/submit", methods=["POST"])
@auth_required
def submit_task(tid):
    db = get_db()
    task = query(db, "SELECT * FROM tasks WHERE id=?", (tid,), one=True)
    if not task: return jsonify({"error": "任务不存在"}), 404
    if task["status"] != "active": return jsonify({"error": "任务已结束"}), 400
    m = get_member(db, task["channel_id"], g.user["id"])
    if not m or m["status"] != "active":
        return jsonify({"error": "请先加入频道"}), 403
    d = request.json or {}
    content = (d.get("content") or "任务完成").strip()
    image = d.get("image", "")
    pid = new_id()
    status = "approved" if m["role"] in ("creator", "admin") else "pending"
    execute(db, """INSERT INTO posts(id,channel_id,author_id,content,image,post_type,task_id,status,created_at)
        VALUES(?,?,?,?,?,?,?,?,?)""", (pid, task["channel_id"], g.user["id"], content, image, "task_submit", tid, status, now()))
    if status == "approved":
        execute(db, "UPDATE members SET points=points+? WHERE channel_id=? AND user_id=?",
                (task["points"], task["channel_id"], g.user["id"]))
        execute(db, "UPDATE tasks SET status='done' WHERE id=?", (tid,))
    return jsonify({"id": pid, "status": status})

# ============ 商城 ============
@app.route("/api/channels/<cid>/shop", methods=["GET"])
@auth_required
def list_shop(cid):
    db = get_db()
    items = query(db, "SELECT * FROM shop_items WHERE channel_id=? ORDER BY created_at DESC", (cid,))
    return jsonify(items)

@app.route("/api/channels/<cid>/shop", methods=["POST"])
@auth_required
def add_shop_item(cid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    d = request.json or {}
    name = (d.get("name") or "").strip()
    if not name: return jsonify({"error": "物品名称不能为空"}), 400
    points_cost = int(d.get("points_cost", 0))
    if points_cost <= 0: return jsonify({"error": "所需积分必须大于0"}), 400
    iid = new_id()
    execute(db, """INSERT INTO shop_items(id,channel_id,name,description,points_cost,image,stock,created_at)
        VALUES(?,?,?,?,?,?,?,?)""", (iid, cid, name, d.get("description", ""),
        points_cost, d.get("image", ""), int(d.get("stock", -1)), now()))
    return jsonify({"id": iid})

@app.route("/api/shop/<iid>/redeem", methods=["POST"])
@auth_required
def redeem_item(iid):
    db = get_db()
    item = query(db, "SELECT * FROM shop_items WHERE id=?", (iid,), one=True)
    if not item: return jsonify({"error": "物品不存在"}), 404
    m = get_member(db, item["channel_id"], g.user["id"])
    if not m or m["status"] != "active":
        return jsonify({"error": "请先加入频道"}), 403
    if m["points"] < item["points_cost"]:
        return jsonify({"error": "积分不足"}), 400
    if item["stock"] == 0:
        return jsonify({"error": "物品已兑完"}), 400
    rid = new_id()
    execute(db, "UPDATE members SET points=points-? WHERE channel_id=? AND user_id=?",
            (item["points_cost"], item["channel_id"], g.user["id"]))
    if item["stock"] > 0:
        execute(db, "UPDATE shop_items SET stock=stock-1 WHERE id=?", (iid,))
    execute(db, """INSERT INTO redemptions(id,item_id,channel_id,user_id,created_at)
        VALUES(?,?,?,?,?)""", (rid, iid, item["channel_id"], g.user["id"], now()))
    return jsonify({"ok": True, "remaining_points": m["points"] - item["points_cost"]})

@app.route("/api/channels/<cid>/redemptions", methods=["GET"])
@auth_required
def list_redemptions(cid):
    db = get_db()
    me, err = require_admin(db, cid, g.user["id"])
    if err: return jsonify({"error": err[0]}), err[1]
    rows = query(db, """SELECT r.*, s.name as item_name, s.points_cost, u.username
        FROM redemptions r JOIN shop_items s ON r.item_id=s.id
        JOIN users u ON r.user_id=u.id WHERE r.channel_id=?
        ORDER BY r.created_at DESC""", (cid,))
    return jsonify(rows)

# ============ 图片上传 ============
@app.route("/api/upload", methods=["POST"])
@auth_required
def upload():
    d = request.json or {}
    img_data = d.get("image", "")
    if not img_data: return jsonify({"error": "没有图片数据"}), 400
    if "," in img_data:
        img_data = img_data.split(",", 1)[1]
    try:
        raw = base64.b64decode(img_data)
    except Exception:
        return jsonify({"error": "图片数据无效"}), 400
    if len(raw) > 8 * 1024 * 1024:
        return jsonify({"error": "图片不能超过8MB"}), 400
    fname = new_id() + ".jpg"
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as f:
        f.write(raw)
    return jsonify({"url": "/uploads/" + fname})

@app.route("/uploads/<fname>")
def serve_upload(fname):
    return send_from_directory(UPLOAD_DIR, fname)

# ============ 启动 ============
init_db()
if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
