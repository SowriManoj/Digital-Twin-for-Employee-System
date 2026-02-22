from flask import Flask, render_template, request, redirect, session

from datetime import datetime,timedelta

import sqlite3

from datetime import datetime

from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

app.secret_key = "supersecretkey"

DATABASE = "database.db"

# ------------------ DATABASE INIT ------------------

def init_db():

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("""

        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            name TEXT,

            username TEXT UNIQUE,

            password TEXT,

            role TEXT

        )

    """)

    cursor.execute("""

        CREATE TABLE IF NOT EXISTS logs (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT,

            action TEXT,

            timestamp TEXT

        )

    """)

    conn.commit()

    conn.close()

init_db()
#------------------- AI Risk Detection--------------

def calculate_risk(username, action):

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    risk = "Low"

    score = 0

    # Count failed login attempts in last 5 minutes

    cursor.execute("""

        SELECT COUNT(*) FROM logs

        WHERE username=? AND action='Failed Login'

        AND timestamp >= datetime('now','-5 minutes')

    """, (username,))

    failed_attempts = cursor.fetchone()[0]

    # Brute force detection

    if failed_attempts >= 5:

        score += 7

    elif failed_attempts >= 3:

        score += 4

    # Detect admin sensitive actions

    if action in ["Deleted Employee", "Added Employee"]:

        score += 3

    # Detect abnormal login time

    hour = datetime.now().hour

    if hour >= 0 and hour <= 5:

        score += 3

    # Assign risk level

    if score >= 7:

        risk = "High"

    elif score >= 4:

        risk = "Medium"

    else:

        risk = "Low"

    conn.close()

    return risk

# ------------------ HOME ------------------

@app.route('/')

def home():

    return redirect('/login')

# ------------------ REGISTER ------------------

@app.route('/register', methods=['GET','POST'])

def register():

    if request.method == 'POST':

        name = request.form['name']

        username = request.form['username']

        password = generate_password_hash(request.form['password'])

        role = "user"

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute("INSERT INTO users (name, username, password, role) VALUES (?, ?, ?, ?)",

                       (name, username, password, role))

        conn.commit()

        conn.close()

        return redirect('/login')

    return render_template("register.html")

# ---------------Forgot Password-------------

@app.route('/forgot_password', methods=['GET', 'POST'])

def forgot_password():

    if request.method == 'POST':

        username = request.form['username']

        new_password = request.form['new_password']

        hashed_password = generate_password_hash(new_password)

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute(

            "UPDATE users SET password=? WHERE username=?",

            (hashed_password, username)

        )

        conn.commit()

        conn.close()

        return redirect('/login')

    return render_template('forgot_password.html')

# ---------------- LOGIN ----------------

@app.route('/login', methods=['GET', 'POST'])

def login():

    if request.method == 'POST':

        username = request.form['username']

        password = request.form['password']

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute("SELECT * FROM users WHERE username=?", (username,))

        user = cursor.fetchone()

        # ---------------- SUCCESS LOGIN ----------------

        if user and check_password_hash(user[3], password):

            session['user_id'] = user[0]

            session['name'] = user[1]

            session['role'] = user[4]

            # Calculate AI Risk

            risk = calculate_risk(username, "Logged In")

            # Insert log with AI risk level

            cursor.execute("""

                INSERT INTO logs (username, action, timestamp, risk)

                VALUES (?, ?, ?, ?)

            """, (username, "Logged In", datetime.now(), risk))

            conn.commit()

            conn.close()

            return redirect('/dashboard')

        # ---------------- FAILED LOGIN ----------------
        else:

          # Calculate AI risk

          risk = calculate_risk(username, "Failed Login")

          conn = sqlite3.connect(DATABASE)

          cursor = conn.cursor()

          cursor.execute("""

          INSERT INTO logs (username, action, timestamp, risk)

          VALUES (?, ?, ?, ?)

          """, (username, "Failed Login", datetime.now(), risk))

          conn.commit()

          conn.close()

          # Digital Twin logging

          conn2 = sqlite3.connect(DATABASE)

          cursor2 = conn2.cursor()

          cursor2.execute("""

          INSERT INTO twin_logs (username, action, risk, timestamp)

          VALUES (?, ?, ?, datetime('now'))

          """, (username, "Real Login Attack from Kali", risk))

          conn2.commit()

          conn2.close()

          return "Invalid Credentials"

    return render_template("login.html")
# ---------------- DASHBOARD ----------------

@app.route('/dashboard')

def dashboard():

    if 'user_id' not in session:

        return redirect('/login')

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    # Total users

    cursor.execute("SELECT COUNT(*) FROM users")

    total_users = cursor.fetchone()[0]

    # Total admins

    cursor.execute("SELECT COUNT(*) FROM users WHERE role='admin'")

    total_admins = cursor.fetchone()[0]

    # Total logs

    cursor.execute("SELECT COUNT(*) FROM logs")

    total_logs = cursor.fetchone()[0]

    # AI High Risk Threat Count

    cursor.execute("SELECT COUNT(*) FROM logs WHERE risk='High'")

    high_risk = cursor.fetchone()[0]

    conn.close()

    return render_template(

        "dashboard.html",

        total_users=total_users,

        total_admins=total_admins,

        total_logs=total_logs,

        high_risk=high_risk

    )

# ------------------ EMPLOYEES ------------------

@app.route('/employees')

def employees():

    if 'role' not in session or session['role'] != "admin":

        return redirect('/dashboard')

    search = request.args.get("search")

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    if search:

        cursor.execute("SELECT * FROM users WHERE name LIKE ?", ('%'+search+'%',))

    else:

        cursor.execute("SELECT * FROM users")

    users = cursor.fetchall()

    conn.close()

    return render_template("employees.html", users=users)

# ------------------ ADD EMPLOYEE ------------------

@app.route('/add_employee', methods=['GET','POST'])

def add_employee():

    if 'role' not in session or session['role'] != "admin":

        return redirect('/dashboard')

    if request.method == 'POST':

        name = request.form['name']

        username = request.form['username']

        password = generate_password_hash(request.form['password'])

        role = request.form['role']

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute("INSERT INTO users (name, username, password, role) VALUES (?, ?, ?, ?)",

                       (name, username, password, role))

        cursor.execute("INSERT INTO logs (username, action, timestamp) VALUES (?, ?, ?)",

                       (session['name'], f"Added employee {username}", datetime.now()))

        conn.commit()

        conn.close()

        return redirect('/employees')

    return render_template("add_employee.html")

# ---------------- DELETE EMPLOYEE ----------------

@app.route('/delete_employee/<int:user_id>')

def delete_employee(user_id):

    # Allow only admin

    if 'role' not in session or session['role'] != 'admin':

        return redirect('/dashboard')

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    # Delete employee

    cursor.execute("DELETE FROM users WHERE id=?", (user_id,))

    # AI risk detection for admin action

    risk = calculate_risk(session['name'], "Deleted Employee")

    # Log admin delete activity with risk level

    cursor.execute("""

        INSERT INTO logs (username, action, timestamp, risk)

        VALUES (?, ?, ?, ?)

    """, (session['name'], "Deleted Employee", datetime.now(), risk))

    conn.commit()

    conn.close()

    return redirect('/employees')

# ------------------ LOGS ------------------

@app.route('/logs')

def logs():

    if 'role' not in session or session['role'] != "admin":

        return redirect('/dashboard')

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs ORDER BY id DESC")

    log_data = cursor.fetchall()

    conn.close()

    return render_template("logs.html", logs=log_data)

# ------------------ PROFILE ------------------

@app.route('/profile')

def profile():

    if 'user_id' not in session:

        return redirect('/login')

    return render_template("profile.html")

# ------------------ LOGOUT ------------------

@app.route('/logout')

def logout():

    if 'name' in session:

        conn = sqlite3.connect(DATABASE)

        cursor = conn.cursor()

        cursor.execute("INSERT INTO logs (username, action, timestamp) VALUES (?, ?, ?)",

                       (session['name'], "Logged Out", datetime.now()))

        conn.commit()

        conn.close()

    session.clear()

    return redirect('/login')

# ---------------- DIGITAL TWIN PANEL ----------------

@app.route('/digital_twin')

def digital_twin():

    if 'user_id' not in session:

        return redirect('/login')

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("SELECT * FROM twin_logs ORDER BY id DESC")

    twin_logs = cursor.fetchall()

    conn.close()

    return render_template("digital_twin.html", twin_logs=twin_logs)

# ---------------- SIMULATE ATTACK ----------------

@app.route('/simulate_attack/<attack_type>')

def simulate_attack(attack_type):

    if 'user_id' not in session:

        return redirect('/login')

    username = session['name']

    if attack_type == "bruteforce":

        action = "Simulated Brute Force Attack"

        risk = "High"

    elif attack_type == "sql":

        action = "Simulated SQL Injection Attack"

        risk = "High"

    elif attack_type == "failed":

        action = "Simulated Failed Login Attack"

        risk = "Medium"

    else:

        action = "Normal Activity"

        risk = "Low"

    conn = sqlite3.connect(DATABASE)

    cursor = conn.cursor()

    cursor.execute("""

        INSERT INTO twin_logs (username, action, risk, timestamp)

        VALUES (?, ?, ?, ?)

    """, (username, action, risk, datetime.now()))

    conn.commit()

    conn.close()

    return redirect('/digital_twin')


if __name__ == "__main__":

    app.run(host="0.0.0.0",port=5000,debug=True)
