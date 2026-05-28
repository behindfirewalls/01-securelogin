import os
import bcrypt
from flask import Flask, render_template, request, redirect, url_for, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from database import get_db, init_db

app = Flask(__name__)

# FIX 4: Strong secret key from environment variable
# os.urandom(32) generates 32 cryptographically random bytes
# If the environment variable SECRET_KEY is not set, generate one at runtime
# In production this would always come from an environment variable
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(32))

# FIX 3: Rate limiting
# Limiter checks the IP address of every request
# key_func=get_remote_address means "identify users by their IP address"
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[]
)

init_db()


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        email    = request.form['email']
        password = request.form['password']

        # FIX 1: Hash the password with bcrypt before storing
        # bcrypt.gensalt() generates a random salt — a unique value mixed
        # into the hash so two identical passwords produce different hashes
        # This defeats rainbow table attacks
        # The b'' prefix converts the string to bytes — bcrypt requires bytes
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        conn = get_db()
        try:
            conn.execute(
                'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                (username, email, hashed)
            )
            conn.commit()
            return redirect(url_for('login'))
        except Exception:
            error = 'Username or email already exists.'
        finally:
            conn.close()

    return render_template('register.html', error=error)


@app.route('/login', methods=['GET', 'POST'])
# FIX 3: Rate limit this specific route
# Maximum 5 POST requests per minute per IP address
# After 5 failed attempts, the IP is blocked for 1 minute
@limiter.limit("5 per minute", methods=["POST"])
def login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

        # FIX 2: One identical error message regardless of what failed
        # The attacker cannot tell whether the username exists or the
        # password was wrong — both produce exactly the same response
        # bcrypt.checkpw() compares the submitted password against the
        # stored hash — it never decrypts, only compares
        if user is None or not bcrypt.checkpw(
            password.encode('utf-8'), user['password']
        ):
            error = 'Invalid username or password.'
        else:
            session['user_id']  = user['id']
            session['username'] = user['username']
            return redirect(url_for('dashboard'))

    return render_template('login.html', error=error)


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE id = ?', (session['user_id'],)
    ).fetchone()
    conn.close()

    return render_template('dashboard.html', user=user)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


if __name__ == '__main__':
    app.run(debug=True, port=5001)