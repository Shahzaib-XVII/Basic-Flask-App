import os
from functools import wraps
from flask import Flask, render_template, flash, redirect, url_for, request, abort
from forms import ContactForm
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect

# Lab 8 Imports
from flask_talisman import Talisman # [cite: 27]
from flask_limiter import Limiter # [cite: 35]
from flask_limiter.util import get_remote_address # [cite: 36]
from werkzeug.utils import secure_filename # [cite: 47]
from dotenv import load_dotenv # [cite: 69]
from flask_login import current_user # [cite: 79]

# Task 4: Load Environment Variables from .env file [cite: 70]
load_dotenv()

app = Flask(__name__)

# Task 4: Use Environment Variables for sensitive keys [cite: 71]
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY')
app.config['UPLOAD_FOLDER'] = 'uploads' 
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize Lab 7 security layers
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)

# Task 1: Implement Security Headers (Clickjacking & XSS Protection) [cite: 12, 23]
# Note: force_https=False is set so you can test locally without SSL errors [cite: 30]
Talisman(app, content_security_policy=None, force_https=False)

# Task 2: Rate Limiting Setup [cite: 32]
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"] # [cite: 39]
)

# Task 5: Role-Based Access Control (RBAC) Decorator [cite: 16, 74]
def admin_required(f): # [cite: 82]
    @wraps(f) # [cite: 83]
    def decorated_function(*args, **kwargs): # [cite: 84]
        # Checks if user is authenticated AND has the is_admin flag set to True
        if not current_user.is_authenticated or not getattr(current_user, 'is_admin', False): # [cite: 85, 86]
            abort(403) # Forbidden [cite: 87]
        return f(*args, **kwargs) # [cite: 88]
    return decorated_function # [cite: 89]

# --- Lab 7 Route ---
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    form = ContactForm()
    if form.validate_on_submit():
        flash('Form submitted successfully and securely!')
        return redirect(url_for('contact'))
    return render_template('contact.html', form=form)

# --- Lab 8 Routes ---

# Task 2: Rate Limited Login Route
@app.route("/login", methods=["POST"]) # [cite: 40]
@limiter.limit("5 per minute") # Blocks bots after 5 attempts per minute per IP [cite: 41]
def login(): # [cite: 42]
    # Insert your actual login authentication logic here
    return "Login attempt processed."

# Task 3: Secure File Uploads [cite: 44]
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'} # [cite: 48]

def allowed_file(filename): # [cite: 49]
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS # [cite: 50, 51]

@app.route('/upload', methods=['POST']) # [cite: 52]
def upload_file(): # [cite: 53]
    if 'file' not in request.files:
        return 'No file part', 400
    file = request.files['file'] # [cite: 54]
    
    if file.filename == '':
        return 'No selected file', 400
        
    if file and allowed_file(file.filename): # [cite: 55]
        # secure_filename strips out malicious path injections like ../../etc/passwd [cite: 56]
        filename = secure_filename(file.filename) # [cite: 57]
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename)) # [cite: 61]
        return f'File {filename} uploaded securely!', 200
        
    return 'Invalid file type', 400

# Task 5: Admin Protected Route
@app.route('/admin/delete_user/<int:id>') # [cite: 90]
@admin_required # [cite: 90]
def delete_user(id): # [cite: 91]
    # Only users with is_admin=True can reach this line [cite: 92]
    return f"Admin accessed: User {id} deleted."

if __name__ == "__main__":
    app.run(debug=True)