from flask import Flask, render_template, request, redirect, session
import datetime

app = Flask(__name__)
app.secret_key = 'honeypot_secret_2024'

VNC_PASSWORD = "demo1234"
VNC_HOST     = "10.136.199.199"
VNC_PORT     = "6080"

@app.route('/', methods=['GET', 'POST'])
def index():
    error = None
    if request.method == 'POST':
        if request.form.get('password') == VNC_PASSWORD:
            session['auth'] = True
            return redirect('/vnc')
        error = 'Wrong password. Try again.'
    return render_template('index.html', error=error)

@app.route('/vnc')
def vnc():
    if not session.get('auth'):
        return redirect('/')
    return render_template('vnc.html', host=VNC_HOST, port=VNC_PORT)

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)