import sqlite3
import uuid
import secrets
from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from flask_socketio import SocketIO, send
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from functools import wraps
from flask_socketio import join_room, emit
from flask_talisman import Talisman

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
app.config['SESSION_COOKIE_HTTPONLY'] = True       # JS로 쿠키 접근 못하게 (XSS로 세션 탈취 방지)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'       # CSRF 방어 보조
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)  # 세션 만료 시간
csrf = CSRFProtect(app)
Talisman(app, force_https=False, content_security_policy=None)
DATABASE = 'market.db'
socketio = SocketIO(app)

# 데이터베이스 연결 관리: 요청마다 연결 생성 후 사용, 종료 시 close
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row  # 결과를 dict처럼 사용하기 위함
    return db

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT is_admin FROM user WHERE id = ?", (session['user_id'],))
        user = cursor.fetchone()
        if not user or not user['is_admin']:
            flash('관리자만 접근할 수 있습니다.')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

# 테이블 생성 (최초 실행 시에만)
def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        # 사용자 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                bio TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TEXT,
                is_suspended INTEGER DEFAULT 0,
                balance INTEGER DEFAULT 10000,
                is_admin INTEGER DEFAULT 0
            )
        """)
        # 상품 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS product (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                price TEXT NOT NULL,
                seller_id TEXT NOT NULL,
                is_blocked INTEGER DEFAULT 0
            )
        """)
        # 신고 테이블 생성
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS report (
                id TEXT PRIMARY KEY,
                reporter_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                reason TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS transaction_log (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                amount INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS direct_message (
                id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        db.commit()

# 기본 라우트
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

# 회원가입
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # 입력값 검증
        if not (3 <= len(username) <= 20) or not username.isalnum():
            flash('아이디는 3~20자의 영문/숫자만 가능합니다.')
            return redirect(url_for('register'))
        if not (8 <= len(password) <= 64):
            flash('비밀번호는 8~64자여야 합니다.')
            return redirect(url_for('register'))
        db = get_db()
        cursor = db.cursor()
        # 중복 사용자 체크
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        if cursor.fetchone() is not None:
            flash('이미 존재하는 사용자명입니다.')
            return redirect(url_for('register'))
        user_id = str(uuid.uuid4())
        hashed_password = generate_password_hash(password)
        cursor.execute("INSERT INTO user (id, username, password) VALUES (?, ?, ?)",
                       (user_id, username, hashed_password))
        db.commit()
        flash('회원가입이 완료되었습니다. 로그인 해주세요.')
        return redirect(url_for('login'))
    return render_template('register.html')

# 로그인
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT * FROM user WHERE username = ?", (username,))
        user = cursor.fetchone()

        if user is None:
            flash('아이디 또는 비밀번호가 올바르지 않습니다.')
            return redirect(url_for('login'))

        # 잠금 상태 확인
        if user['locked_until']:
            locked_until = datetime.fromisoformat(user['locked_until'])
            if datetime.now() < locked_until:
                flash('로그인 시도가 너무 많습니다. 잠시 후 다시 시도해주세요.')
                return redirect(url_for('login'))

        if check_password_hash(user['password'], password):
            if user['is_suspended']:
                flash('신고 누적으로 휴면 처리된 계정입니다.')
                return redirect(url_for('login'))
            cursor.execute("UPDATE user SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user['id'],))
            db.commit()
            session.permanent = True
            session['user_id'] = user['id']
            flash('로그인 성공!')
            return redirect(url_for('dashboard'))
        else:
            # 로그인 실패 → 카운트 증가
            new_attempts = user['failed_attempts'] + 1
            if new_attempts >= 5:
                locked_until = (datetime.now() + timedelta(minutes=5)).isoformat()
                cursor.execute("UPDATE user SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                               (new_attempts, locked_until, user['id']))
                flash('5회 로그인 실패로 5분간 계정이 잠깁니다.')
            else:
                cursor.execute("UPDATE user SET failed_attempts = ? WHERE id = ?", (new_attempts, user['id']))
                flash('아이디 또는 비밀번호가 올바르지 않습니다.')
            db.commit()
            return redirect(url_for('login'))
    return render_template('login.html')

# 로그아웃
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('로그아웃되었습니다.')
    return redirect(url_for('index'))

# 대시보드: 사용자 정보와 전체 상품 리스트 표시
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db = get_db()
    cursor = db.cursor()
    # 현재 사용자 조회
    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()
    # 모든 상품 조회
    cursor.execute("SELECT * FROM product WHERE is_blocked = 0")
    all_products = cursor.fetchall()
    return render_template('dashboard.html', products=all_products, user=current_user)

# 상품 검색
@app.route('/search')
def search():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    query = request.args.get('q', '').strip()

    if len(query) > 100:
        flash('검색어는 100자 이하로 입력해주세요.')
        return redirect(url_for('dashboard'))

    db = get_db()
    cursor = db.cursor()
    current_user = None
    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()

    if query:
        like_pattern = f"%{query}%"
        cursor.execute(
            "SELECT * FROM product WHERE is_blocked = 0 AND title LIKE ? ESCAPE '\\'",
            (like_pattern,)
        )
    else:
        cursor.execute("SELECT * FROM product WHERE is_blocked = 0")

    results = cursor.fetchall()
    return render_template('search.html', products=results, query=query, user=current_user)

# 송금
@app.route('/transfer', methods=['GET', 'POST'])
def transfer():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()

    if request.method == 'POST':
        receiver_username = request.form.get('receiver_username', '').strip()
        amount_raw = request.form.get('amount', '')

        # 금액 검증
        try:
            amount = int(amount_raw)
        except ValueError:
            flash('금액은 숫자로 입력해주세요.')
            return redirect(url_for('transfer'))

        if amount <= 0:
            flash('송금액은 0보다 커야 합니다.')
            return redirect(url_for('transfer'))
        if amount > 100000000:
            flash('1회 송금 한도를 초과했습니다.')
            return redirect(url_for('transfer'))

        # 받는 사람 확인
        cursor.execute("SELECT * FROM user WHERE username = ?", (receiver_username,))
        receiver = cursor.fetchone()
        if not receiver:
            flash('존재하지 않는 사용자입니다.')
            return redirect(url_for('transfer'))

        # 자기 자신에게 송금 방지
        if receiver['id'] == session['user_id']:
            flash('본인에게는 송금할 수 없습니다.')
            return redirect(url_for('transfer'))

        # 잔액 재조회 (최신값 확인 — 동시성 문제 완화)
        cursor.execute("SELECT balance FROM user WHERE id = ?", (session['user_id'],))
        sender_balance = cursor.fetchone()['balance']

        if sender_balance < amount:
            flash('잔액이 부족합니다.')
            return redirect(url_for('transfer'))

        # 트랜잭션 처리: 둘 다 성공하거나 둘 다 실패해야 함
        try:
            cursor.execute(
                "UPDATE user SET balance = balance - ? WHERE id = ? AND balance >= ?",
                (amount, session['user_id'], amount)
            )
            if cursor.rowcount == 0:
                raise Exception("잔액 차감 실패 (동시 요청 등으로 잔액 부족)")

            cursor.execute(
                "UPDATE user SET balance = balance + ? WHERE id = ?",
                (amount, receiver['id'])
            )

            log_id = str(uuid.uuid4())
            cursor.execute(
                "INSERT INTO transaction_log (id, sender_id, receiver_id, amount, created_at) VALUES (?, ?, ?, ?, ?)",
                (log_id, session['user_id'], receiver['id'], amount, datetime.now().isoformat())
            )

            db.commit()
            flash(f'{receiver_username}님에게 {amount}원을 송금했습니다.')
        except Exception:
            db.rollback()
            flash('송금 처리 중 오류가 발생했습니다. 다시 시도해주세요.')

        return redirect(url_for('transfer'))

    return render_template('transfer.html', user=current_user)    

# 프로필 페이지: bio 업데이트 가능
@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    db = get_db()
    cursor = db.cursor()
    if request.method == 'POST':
        bio = request.form.get('bio', '')
        if len(bio) > 500:
            flash('소개글은 500자 이하여야 합니다.')
            return redirect(url_for('profile'))
        cursor.execute("UPDATE user SET bio = ? WHERE id = ?", (bio, session['user_id']))
        db.commit()
        flash('프로필이 업데이트되었습니다.')
        return redirect(url_for('profile'))
    cursor.execute("SELECT * FROM user WHERE id = ?", (session['user_id'],))
    current_user = cursor.fetchone()
    return render_template('profile.html', user=current_user)

# 상품 등록
@app.route('/product/new', methods=['GET', 'POST'])
def new_product():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        title = request.form['title']
        description = request.form['description']
        price = request.form['price']
        # 입력값 검증
        if not title or len(title) > 100:
            flash('상품명은 1~100자여야 합니다.')
            return redirect(url_for('new_product'))
        if not description or len(description) > 2000:
            flash('상품 설명은 1~2000자여야 합니다.')
            return redirect(url_for('new_product'))
        try:
            price_value = float(price)
            if price_value < 0 or price_value > 100000000:
                raise ValueError
        except ValueError:
            flash('가격은 0 이상의 숫자로 입력해주세요.')
            return redirect(url_for('new_product'))

        db = get_db()
        cursor = db.cursor()
        product_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO product (id, title, description, price, seller_id) VALUES (?, ?, ?, ?, ?)",
            (product_id, title, description, price, session['user_id'])
        )
        db.commit()
        flash('상품이 등록되었습니다.')
        return redirect(url_for('dashboard'))
    return render_template('new_product.html')

# 상품 상세보기
@app.route('/product/<product_id>')
def view_product(product_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ? AND is_blocked = 0", (product_id,))
    product = cursor.fetchone()
    if not product:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('dashboard'))
    # 판매자 정보 조회
    cursor.execute("SELECT * FROM user WHERE id = ?", (product['seller_id'],))
    seller = cursor.fetchone()
    return render_template('view_product.html', product=product, seller=seller)

# 상품 수정
@app.route('/product/<product_id>/edit', methods=['GET', 'POST'])
def edit_product(product_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()

    if not product:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('dashboard'))

    # 소유자 확인 — 본인 상품이 아니면 차단
    if product['seller_id'] != session['user_id']:
        flash('본인이 등록한 상품만 수정할 수 있습니다.')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form['title']
        description = request.form['description']
        price = request.form['price']

        if not title or len(title) > 100:
            flash('상품명은 1~100자여야 합니다.')
            return redirect(url_for('edit_product', product_id=product_id))
        if not description or len(description) > 2000:
            flash('상품 설명은 1~2000자여야 합니다.')
            return redirect(url_for('edit_product', product_id=product_id))
        try:
            price_value = float(price)
            if price_value < 0 or price_value > 100000000:
                raise ValueError
        except ValueError:
            flash('가격은 0 이상의 숫자로 입력해주세요.')
            return redirect(url_for('edit_product', product_id=product_id))

        cursor.execute(
            "UPDATE product SET title = ?, description = ?, price = ? WHERE id = ? AND seller_id = ?",
            (title, description, price, product_id, session['user_id'])
        )
        db.commit()
        flash('상품이 수정되었습니다.')
        return redirect(url_for('view_product', product_id=product_id))

    return render_template('edit_product.html', product=product)

# 상품 삭제
@app.route('/product/<product_id>/delete', methods=['POST'])
def delete_product(product_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM product WHERE id = ?", (product_id,))
    product = cursor.fetchone()

    if not product:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('dashboard'))

    # 소유자 확인
    if product['seller_id'] != session['user_id']:
        flash('본인이 등록한 상품만 삭제할 수 있습니다.')
        return redirect(url_for('dashboard'))

    cursor.execute("DELETE FROM product WHERE id = ? AND seller_id = ?", (product_id, session['user_id']))
    db.commit()
    flash('상품이 삭제되었습니다.')
    return redirect(url_for('dashboard'))

# 신고하기
@app.route('/report', methods=['GET', 'POST'])
def report():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    if request.method == 'POST':
        target_id = request.form['target_id']
        reason = request.form['reason']

        if not reason or len(reason) > 500:
            flash('신고 사유는 1~500자여야 합니다.')
            return redirect(url_for('report'))

        db = get_db()
        cursor = db.cursor()

        cursor.execute("SELECT id FROM user WHERE id = ? UNION SELECT id FROM product WHERE id = ?", (target_id, target_id))
        if cursor.fetchone() is None:
            flash('존재하지 않는 신고 대상입니다.')
            return redirect(url_for('report'))

        # 동일 사용자의 반복 신고 방지: 같은 대상 중복 신고 차단
        cursor.execute(
            "SELECT id FROM report WHERE reporter_id = ? AND target_id = ?",
            (session['user_id'], target_id)
        )
        if cursor.fetchone() is not None:
            flash('이미 신고한 대상입니다.')
            return redirect(url_for('report'))

        report_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO report (id, reporter_id, target_id, reason) VALUES (?, ?, ?, ?)",
            (report_id, session['user_id'], target_id, reason)
        )

        # 누적 신고 횟수 확인 (서로 다른 신고자 기준)
        cursor.execute(
            "SELECT COUNT(DISTINCT reporter_id) as cnt FROM report WHERE target_id = ?",
            (target_id,)
        )
        report_count = cursor.fetchone()['cnt']

        THRESHOLD = 3  # 신고 3회 이상이면 자동 조치

        if report_count >= THRESHOLD:
            # 대상이 상품인지 유저인지 확인 후 처리
            cursor.execute("SELECT id FROM product WHERE id = ?", (target_id,))
            if cursor.fetchone():
                cursor.execute("UPDATE product SET is_blocked = 1 WHERE id = ?", (target_id,))
            else:
                cursor.execute("UPDATE user SET is_suspended = 1 WHERE id = ?", (target_id,))

        db.commit()
        flash('신고가 접수되었습니다.')
        return redirect(url_for('dashboard'))
    prefill_target_id = request.args.get('target_id', '')
    return render_template('report.html', target_id=prefill_target_id)    

# 관리자 대시보드
@app.route('/admin')
@admin_required
def admin_dashboard():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, username, is_suspended, is_admin FROM user")
    users = cursor.fetchall()
    cursor.execute("SELECT id, title, seller_id, is_blocked FROM product")
    products = cursor.fetchall()
    cursor.execute("SELECT id, reporter_id, target_id, reason FROM report")
    reports = cursor.fetchall()
    return render_template('admin.html', users=users, products=products, reports=reports)

# 관리자: 유저 휴면/해제 토글
@app.route('/admin/user/<user_id>/toggle_suspend', methods=['POST'])
@admin_required
def admin_toggle_suspend(user_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT is_suspended FROM user WHERE id = ?", (user_id,))
    target = cursor.fetchone()
    if not target:
        flash('사용자를 찾을 수 없습니다.')
        return redirect(url_for('admin_dashboard'))
    new_status = 0 if target['is_suspended'] else 1
    cursor.execute("UPDATE user SET is_suspended = ? WHERE id = ?", (new_status, user_id))
    db.commit()
    flash('사용자 상태가 변경되었습니다.')
    return redirect(url_for('admin_dashboard'))

# 관리자: 상품 차단/해제 토글
@app.route('/admin/product/<product_id>/toggle_block', methods=['POST'])
@admin_required
def admin_toggle_block(product_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT is_blocked FROM product WHERE id = ?", (product_id,))
    target = cursor.fetchone()
    if not target:
        flash('상품을 찾을 수 없습니다.')
        return redirect(url_for('admin_dashboard'))
    new_status = 0 if target['is_blocked'] else 1
    cursor.execute("UPDATE product SET is_blocked = ? WHERE id = ?", (new_status, product_id))
    db.commit()
    flash('상품 상태가 변경되었습니다.')
    return redirect(url_for('admin_dashboard'))

# 관리자: 상품 강제 삭제
@app.route('/admin/product/<product_id>/delete', methods=['POST'])
@admin_required
def admin_delete_product(product_id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute("DELETE FROM product WHERE id = ?", (product_id,))
    db.commit()
    flash('상품이 삭제되었습니다.')
    return redirect(url_for('admin_dashboard'))    

# 실시간 채팅: 클라이언트가 메시지를 보내면 전체 브로드캐스트
@socketio.on('send_message')
def handle_send_message_event(data):
    # 1. 로그인 여부 확인
    if 'user_id' not in session:
        return  # 비로그인 사용자는 메시지 전송 무시

    # 2. 메시지 내용 검증
    message = data.get('message', '')
    if not isinstance(message, str) or len(message.strip()) == 0:
        return
    if len(message) > 500:  # 길이 제한
        message = message[:500]

    # 3. 발신자 정보는 클라이언트가 아니라 서버(세션)에서 가져오기
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username FROM user WHERE id = ?", (session['user_id'],))
    user = cursor.fetchone()
    if not user:
        return

    # 4. 서버가 최종 데이터 구성 (클라이언트가 보낸 값 그대로 믿지 않음)
    safe_data = {
        'message_id': str(uuid.uuid4()),
        'username': user['username'],
        'message': message
    }
    send(safe_data, broadcast=True)

# 1:1 채팅 페이지
@app.route('/chat/<other_username>')
def direct_chat(other_username):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM user WHERE username = ?", (other_username,))
    other_user = cursor.fetchone()
    if not other_user:
        flash('존재하지 않는 사용자입니다.')
        return redirect(url_for('dashboard'))
    if other_user['id'] == session['user_id']:
        flash('본인과는 채팅할 수 없습니다.')
        return redirect(url_for('dashboard'))

    # 두 유저 id를 정렬해서 고유한 room 이름 생성 (누가 먼저 시작하든 같은 room)
    ids = sorted([session['user_id'], other_user['id']])
    room_name = f"dm_{ids[0]}_{ids[1]}"

    # 기존 대화 내역 조회
    cursor.execute("""
        SELECT dm.*, u.username as sender_username
        FROM direct_message dm
        JOIN user u ON dm.sender_id = u.id
        WHERE (dm.sender_id = ? AND dm.receiver_id = ?)
           OR (dm.sender_id = ? AND dm.receiver_id = ?)
        ORDER BY dm.created_at ASC
    """, (session['user_id'], other_user['id'], other_user['id'], session['user_id']))
    history = cursor.fetchall()

    return render_template('direct_chat.html', other_user=other_user, room_name=room_name, history=history)

# 1:1 채팅 room 입장
@socketio.on('join_dm')
def handle_join_dm(data):
    if 'user_id' not in session:
        return
    room_name = data.get('room_name', '')
    # room 이름이 본인 id를 포함하는지 검증 (다른 사람 대화방에 몰래 입장 방지)
    if session['user_id'] not in room_name:
        return
    join_room(room_name)

# 1:1 메시지 전송
@socketio.on('send_dm')
def handle_send_dm(data):
    if 'user_id' not in session:
        return

    room_name = data.get('room_name', '')
    if session['user_id'] not in room_name:
        return  # 본인이 속하지 않은 room에는 전송 불가

    receiver_id = data.get('receiver_id', '')
    message = data.get('message', '')
    if not isinstance(message, str) or len(message.strip()) == 0:
        return
    if len(message) > 500:
        message = message[:500]

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT username FROM user WHERE id = ?", (session['user_id'],))
    sender = cursor.fetchone()
    if not sender:
        return

    # 받는 사람이 실제 존재하는지 확인
    cursor.execute("SELECT id FROM user WHERE id = ?", (receiver_id,))
    if not cursor.fetchone():
        return

    msg_id = str(uuid.uuid4())
    created_at = datetime.now().isoformat()
    cursor.execute(
        "INSERT INTO direct_message (id, sender_id, receiver_id, message, created_at) VALUES (?, ?, ?, ?, ?)",
        (msg_id, session['user_id'], receiver_id, message, created_at)
    )
    db.commit()

    safe_data = {
        'message_id': msg_id,
        'sender_username': sender['username'],
        'message': message
    }
    emit('dm_message', safe_data, room=room_name)

@app.route('/messages')
def message_list():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    db = get_db()
    cursor = db.cursor()
    # 나와 대화한 적 있는 상대방 목록 (최신 메시지 순)
    cursor.execute("""
        SELECT DISTINCT u.username,
               MAX(dm.created_at) as last_time
        FROM direct_message dm
        JOIN user u ON u.id = CASE
            WHEN dm.sender_id = ? THEN dm.receiver_id
            ELSE dm.sender_id
        END
        WHERE dm.sender_id = ? OR dm.receiver_id = ?
        GROUP BY u.username
        ORDER BY last_time DESC
    """, (session['user_id'], session['user_id'], session['user_id']))
    conversations = cursor.fetchall()
    return render_template('message_list.html', conversations=conversations)

if __name__ == '__main__':
    init_db()  # 앱 컨텍스트 내에서 테이블 생성
    socketio.run(app, debug=False)
