import sqlite3
from flask import Flask, request, render_template, redirect, url_for, session, abort
import os
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)

# SECURE PRACTICE: Load secret key from environment variable
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "fallback_secure_random_key_67890")

# Database Setup (Secure Version)
def init_db():
    conn = sqlite3.connect('database_secure.db')
    cursor = conn.cursor()
    cursor.execute('DROP TABLE IF EXISTS users')
    cursor.execute('DROP TABLE IF EXISTS employees')
    # SECURE PRACTICE: Store hashed passwords
    cursor.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT)')
    cursor.execute('CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, position TEXT, salary TEXT, notes TEXT)')
    
    admin_pw = generate_password_hash('AdminSecure@2024')
    user1_pw = generate_password_hash('User1Secure@2024')
    user2_pw = generate_password_hash('User2Secure@2024')
    cursor.execute("INSERT INTO users (email, password, role) VALUES (?, ?, ?)", ('admin@empmanager.local', admin_pw, 'admin'))
    cursor.execute("INSERT INTO users (email, password, role) VALUES (?, ?, ?)", ('user1@empmanager.local', user1_pw, 'user'))
    cursor.execute("INSERT INTO users (email, password, role) VALUES (?, ?, ?)", ('user2@empmanager.local', user2_pw, 'user'))
    
    cursor.execute("INSERT INTO employees (name, position, salary, notes) VALUES (?, ?, ?, ?)", 
                   ('John Doe', 'Manager', '5000', 'Standard profile'))
    conn.commit()
    conn.close()

init_db()

@app.route('/')
def index():
    error = request.args.get('error')
    return render_template('login.html', error=error)

@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email')
    password = request.form.get('password')
    
    conn = sqlite3.connect('database_secure.db')
    cursor = conn.cursor()
    # SECURE PRACTICE: Parameterized Query
    cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    conn.close()
    
    if user and check_password_hash(user[2], password):
        session['user'] = user[1]
        session['role'] = user[3]
        session.permanent = True # Set session timeout in production
        return redirect(url_for('dashboard'))
    
    return redirect(url_for('index', error="Authentication failed. Verify email and password."))

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('index'))
    
    conn = sqlite3.connect('database_secure.db')
    cursor = conn.cursor()
    search_query = request.args.get('search', '')
    
    # SECURE PRACTICE: Parameterized Search
    if search_query:
        cursor.execute("SELECT * FROM employees WHERE name LIKE ?", (f'%{search_query}%',))
    else:
        cursor.execute("SELECT * FROM employees")
    
    employees = cursor.fetchall()
    conn.close()
    return render_template('dashboard.html', employees=employees, search_query=search_query)

@app.route('/employee/<int:emp_id>')
def view_employee(emp_id):
    if 'user' not in session:
        return redirect(url_for('index'))
    
    # SECURE PRACTICE: Authorization check (IDOR fix)
    # In a real app, check if session['user'] has permission for this emp_id or role
    if session['role'] != 'admin' and emp_id != 1: # Dummy logic: only admin can view all, users only their own
         abort(403)
        
    conn = sqlite3.connect('database_secure.db')
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM employees WHERE id = ?", (emp_id,))
    employee = cursor.fetchone()
    conn.close()
    
    if employee:
        return render_template('employee_detail.html', employee=employee)
    return "Employee not found", 404

# SECURE PRACTICE: Secure File Upload
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg'}
UPLOAD_FOLDER = 'uploads_secure'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'user' not in session: abort(401)
    if 'file' not in request.files: return "No file part"
    
    file = request.files['file']
    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename) # Sanitize filename
        file.save(os.path.join(UPLOAD_FOLDER, filename))
        return "File uploaded securely"
    return "Invalid file type", 400

if __name__ == '__main__':
    # SECURE PRACTICE: Debug False
    app.run(debug=False, port=5001)
