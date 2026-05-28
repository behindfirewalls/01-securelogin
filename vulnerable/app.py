from flask import Flask, render_template, request, redirect, url_for, session
from database import get_db, init_db
import os

app = Flask(__name__)

# VULNERABILITY 4: Weak secret key — hardcoded, short, predictable
# A real application uses a long random key stored in an environment variable
# e.g. secrets.token_hex(32)
app.secret_key = 'secret123'

# Initialise the database when the app starts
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

        # VULNERABILITY 1: Password stored in plaintext
        # A secure app would do: password = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        conn = get_db()
        try:
            conn.execute(
                'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                (username, email, password)
            )
            conn.commit()
            return redirect(url_for('login'))
        except Exception:
            error = 'Username or email already exists.'
        finally:
            conn.close()

    return render_template('register.html', error=error)


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # VULNERABILITY 2: No rate limiting
        # This endpoint accepts unlimited requests per second
        # An attacker can send thousands of login attempts with no consequences

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

        if user is None:
            # VULNERABILITY 3: Username enumeration
            # This message is DIFFERENT from the wrong password message
            # An attacker can tell valid usernames from invalid ones
            error = 'Username not found.'
        elif user['password'] != password:
            # VULNERABILITY 3 continued: different message = enumeration possible
            error = 'Incorrect password.'
        else:
            # Successful login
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
    app.run(debug=True)