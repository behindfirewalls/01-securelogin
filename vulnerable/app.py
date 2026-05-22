from flask import Flask

app = Flask(__name__)

@app.route('/')
def home():
    return '<h1>SecureLogin — Vulnerable Version</h1><p>This app is intentionally insecure.Built by David Odes</p>'

@app.route('/login')
def login():
    return '<h1>Login Page</h1><p>Coming soon.</p>'

if __name__ == '__main__':
    app.run(debug=True)