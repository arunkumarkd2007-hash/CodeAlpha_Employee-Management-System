import sqlite3
from flask import Flask, request, render_template, redirect, url_for, session
from werkzeug.utils import secure_filename
import os

app = Flask(__name__)
# VULNERABILITY 9: Security Misconfiguration - Hardcoded, weak Secret Key
app.secret_key = "verysecretkey123" 

# VULNERABILITY 3: Hardcoded Credentials
ADMIN_DB_PASS = "Admin@12345"

# Setup Vulnerable Database
def init_db():
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute('DROP TABLE IF EXISTS users')
    cursor.execute('DROP TABLE IF EXISTS employees')
    # VULNERABILITY 4: Weak Password Storage (Plaintext)
    cursor.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT)')
    cursor.execute('CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, position TEXT, salary TEXT, notes TEXT)')
    
    cursor.execute("INSERT INTO users (email, password, role) VALUES ('admin@empmanager.local', 'admin123', 'admin')")
    cursor.execute("INSERT INTO users (email, password, role) VALUES ('user1@empmanager.local', 'password', 'user')")
    cursor.execute("INSERT INTO users (email, password, role) VALUES ('user2@empmanager.local', 'user123', 'user')")
    
    cursor.execute("INSERT INTO employees (name, position, salary, notes) VALUES ('John Doe', 'Manager', '5000', 'Confidential: Performance issues')")
    cursor.execute("INSERT INTO employees (name, position, salary, notes) VALUES ('Jane Smith', 'Developer', '4000', 'Top performer')")
    conn.commit()
    conn.close()

init_db()

@app.route('/')
def index():
    error = request.args.get('error')
    return render_template('login.html', error=error)

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '')

    if not email or not password:
        return redirect(url_for('index', error="Enter an email and password."))

    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()

    if user and user[2] != password:
        conn.close()
        return redirect(url_for('index', error="Authentication failed. Verify email and password."))

    if not user:
        cursor.execute(
            "INSERT INTO users (email, password, role) VALUES (?, ?, ?)",
            (email, password, 'user')
        )
        conn.commit()
        user = (cursor.lastrowid, email, password, 'user')

    conn.close()

    session['user'] = user[1]
    session['role'] = user[3]
    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('index'))
    
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    # VULNERABILITY 7: Missing Input Validation (Search)
    search_query = request.args.get('search', '')
    if search_query:
        # Also vulnerable to SQLi
        cursor.execute(f"SELECT * FROM employees WHERE name LIKE '%{search_query}%'")
    else:
        cursor.execute("SELECT * FROM employees")
    
    employees = cursor.fetchall()
    conn.close()
    message = request.args.get('message')
    error = request.args.get('error')
    return render_template(
        'dashboard.html',
        employees=employees,
        search_query=search_query,
        message=message,
        error=error
    )

# VULNERABILITY 6: Insecure Direct Object Reference (IDOR)
@app.route('/employee/<int:emp_id>')
def view_employee(emp_id):
    if 'user' not in session:
        return redirect(url_for('index'))
        
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM employees WHERE id = ?", (emp_id,))
    employee = cursor.fetchone()
    conn.close()
    
    if employee:
        # VULNERABILITY 2: Cross-Site Scripting (XSS) - Rendering unescaped notes
        return render_template('employee_detail.html', employee=employee)
    return "Employee not found", 404

# VULNERABILITY 10: Insecure File Upload
UPLOAD_FOLDER = 'uploads'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

@app.route('/employee/add', methods=['POST'])
def add_employee():
    if 'user' not in session:
        return redirect(url_for('index'))

    name = request.form.get('name', '').strip()
    position = request.form.get('position', '').strip()
    salary = request.form.get('salary', '').strip()
    notes = request.form.get('notes', '').strip()

    if not name or not position or not salary:
        return redirect(url_for('dashboard', error="Name, role, and salary are required."))

    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO employees (name, position, salary, notes) VALUES (?, ?, ?, ?)",
        (name, position, salary, notes)
    )
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard', message="User details added successfully."))

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'user' not in session:
        return redirect(url_for('index'))

    if 'file' not in request.files:
        return redirect(url_for('dashboard', error="Choose a file before uploading."))

    file = request.files['file']
    if file.filename == '':
        return redirect(url_for('dashboard', error="Choose a file before uploading."))

    filename = secure_filename(file.filename)
    if not filename:
        return redirect(url_for('dashboard', error="Invalid file name."))

    file.save(os.path.join(UPLOAD_FOLDER, filename))
    return redirect(url_for('dashboard', message=f"File {filename} uploaded successfully."))

# VULNERABILITY 8: Sensitive Information Exposure (Debug Info)
@app.route('/debug')
def debug_info():
    # Exposing internal environment settings
    return str(os.environ)

if __name__ == '__main__':
    # VULNERABILITY 8: Sensitive Information Exposure (Debug Mode)
    app.run(debug=True, port=5000)
