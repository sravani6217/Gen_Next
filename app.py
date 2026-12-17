
import os
import re
import json
import uuid
from pathlib import Path
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from PyPDF2 import PdfReader
from docx import Document

load_dotenv()
BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY", ""),
    SQLALCHEMY_DATABASE_URI=os.getenv(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'gennext.db'}"
    ),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    UPLOAD_FOLDER=str(BASE_DIR / "uploads"),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("FLASK_ENV") == "production",
)

if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set a non-empty SECRET_KEY in your .env file.")

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)
csrf = CSRFProtect(app)

ALLOWED_EXTENSIONS = {"pdf", "docx", "txt"}


# --------------------------------------------------
# DATABASE MODELS
# --------------------------------------------------

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    password = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Candidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False,
        index=True
    )
    name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150))
    filename = db.Column(db.String(255))
    resume_text = db.Column(db.Text)
    skills = db.Column(db.Text)
    score = db.Column(db.Float, default=0)
    matched_skills = db.Column(db.Text, default="[]")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)
    price = db.Column(db.Float, nullable=False)
    image = db.Column(db.String(255))


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False,
        index=True
    )
    total = db.Column(db.Float, nullable=False)
    status = db.Column(db.String(50), default="Placed")
    items = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


# --------------------------------------------------
# AUTHENTICATION HELPERS
# --------------------------------------------------

def logged_in():
    return "user_id" in session


def login_required_redirect():
    if not logged_in():
        flash("Please log in to continue.", "warning")
        return redirect(url_for("login"))
    return None


# --------------------------------------------------
# RESUME PROCESSING
# --------------------------------------------------

def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def extract_resume_text(filepath):
    suffix = Path(filepath).suffix.lower()

    if suffix == ".pdf":
        reader = PdfReader(filepath)

        if reader.is_encrypted:
            raise ValueError("Password-protected PDFs are not supported.")

        return "\n".join(
            page.extract_text() or ""
            for page in reader.pages
        )

    if suffix == ".docx":
        doc = Document(filepath)
        return "\n".join(p.text for p in doc.paragraphs)

    if suffix == ".txt":
        return Path(filepath).read_text(
            encoding="utf-8",
            errors="ignore"
        )

    raise ValueError("Unsupported file type.")


# --------------------------------------------------
# CANDIDATE SKILL MATCHING
# --------------------------------------------------

def calculate_candidate_score(resume_text, required_skills):
    skills = list(dict.fromkeys(
        s.strip().lower()
        for s in required_skills.split(",")
        if s.strip()
    ))

    text = (resume_text or "").lower()
    matched = []

    for skill in skills:
        pattern = r"(?<!\w)" + re.escape(skill) + r"(?!\w)"

        if re.search(pattern, text):
            matched.append(skill)

    score = (
        round((len(matched) / len(skills)) * 100, 2)
        if skills else 0
    )

    return score, matched


# --------------------------------------------------
# AWS SNS NOTIFICATION
# --------------------------------------------------

def send_aws_notification(message):
    topic_arn = os.getenv("SNS_TOPIC_ARN")

    if not topic_arn:
        return False

    try:
        client = boto3.client(
            "sns",
            region_name=os.getenv("AWS_REGION", "ap-south-1")
        )

        client.publish(
            TopicArn=topic_arn,
            Message=message,
            Subject="GenNext Notification"
        )

        return True

    except (BotoCoreError, ClientError) as exc:
        app.logger.error("SNS notification failed: %s", exc)
        return False


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


# --------------------------------------------------
# REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or len(name) > 100:
            flash("Enter a valid name (maximum 100 characters).", "danger")

        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Enter a valid email address.", "danger")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")

        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")

        else:
            user = User(
                name=name,
                email=email,
                password=generate_password_hash(password)
            )

            db.session.add(user)

            try:
                db.session.commit()
                flash("Account created. You can now log in.", "success")
                return redirect(url_for("login"))

            except Exception:
                db.session.rollback()
                app.logger.exception("Registration failed")
                flash("Registration failed. Please try again.", "danger")

    return render_template("register.html")


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):
            session.clear()
            session["user_id"] = user.id
            session["user_name"] = user.name

            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))

        flash("Incorrect email or password.", "danger")

    return render_template("login.html")


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.post("/logout")
def logout():
    session.clear()
    flash("You have logged out.", "info")
    return redirect(url_for("index"))


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
def dashboard():
    guard = login_required_redirect()

    if guard:
        return guard

    uid = session["user_id"]

    total_candidates = Candidate.query.filter_by(user_id=uid).count()

    shortlisted = Candidate.query.filter(
        Candidate.user_id == uid,
        Candidate.score >= 70
    ).count()

    recent_candidates = Candidate.query.filter_by(
        user_id=uid
    ).order_by(
        Candidate.created_at.desc()
    ).limit(5).all()

    return render_template(
        "dashboard.html",
        total_candidates=total_candidates,
        shortlisted=shortlisted,
        total_products=Product.query.count(),
        recent_candidates=recent_candidates
    )


# --------------------------------------------------
# RESUME UPLOAD
# --------------------------------------------------

@app.route("/upload-resume", methods=["GET", "POST"])
def upload_resume():
    guard = login_required_redirect()

    if guard:
        return guard

    if request.method == "POST":
        file = request.files.get("resume")
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        skills = request.form.get("skills", "").strip()

        if not name or len(name) > 150 or not skills:
            flash("Candidate name and required skills are required.", "danger")
            return redirect(url_for("upload_resume"))

        if email and not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            email
        ):
            flash("Enter a valid candidate email or leave it blank.", "danger")
            return redirect(url_for("upload_resume"))

        if not file or not file.filename or not allowed_file(file.filename):
            flash("Upload a PDF, DOCX, or TXT resume.", "danger")
            return redirect(url_for("upload_resume"))

        safe_name = secure_filename(file.filename)
        stored_name = f"{uuid.uuid4().hex}_{safe_name}"

        path = os.path.join(
            app.config["UPLOAD_FOLDER"],
            stored_name
        )

        try:
            file.save(path)

            resume_text = extract_resume_text(path)

            if not resume_text.strip():
                raise ValueError("No readable text was found in this document.")

            score, matched = calculate_candidate_score(
                resume_text,
                skills
            )

            candidate = Candidate(
                user_id=session["user_id"],
                name=name,
                email=email,
                filename=stored_name,
                resume_text=resume_text,
                skills=skills,
                score=score,
                matched_skills=json.dumps(matched)
            )

            db.session.add(candidate)
            db.session.commit()

            send_aws_notification(
                f"New candidate uploaded: {name}. Matching score: {score}%"
            )

            flash(f"Resume processed. Skill match: {score}%", "success")
            return redirect(url_for("candidates"))

        except Exception as exc:
            db.session.rollback()

            if os.path.exists(path):
                os.remove(path)

            app.logger.exception("Resume processing failed: %s", exc)
            flash("Could not process this resume. Check the file and try again.", "danger")

    return render_template("upload_resume.html")


# --------------------------------------------------
# CANDIDATE FILTERING
# --------------------------------------------------

@app.route("/candidates")
def candidates():
    guard = login_required_redirect()

    if guard:
        return guard

    minimum_score = max(
        0,
        min(100, request.args.get("score", 0, type=float))
    )

    search = request.args.get("search", "").strip()

    query = Candidate.query.filter(
        Candidate.user_id == session["user_id"],
        Candidate.score >= minimum_score
    )

    if search:
        query = query.filter(
            Candidate.name.ilike(f"%{search}%")
        )

    records = query.order_by(Candidate.score.desc()).all()

    parsed = []

    for candidate in records:
        try:
            matched = json.loads(candidate.matched_skills or "[]")
        except (TypeError, json.JSONDecodeError):
            matched = []

        parsed.append({
            "record": candidate,
            "matched": matched
        })

    return render_template(
        "candidates.html",
        candidates=parsed,
        minimum_score=minimum_score,
        search=search
    )


# --------------------------------------------------
# PRODUCT LISTING
# --------------------------------------------------

@app.route("/products")
def products():
    return render_template(
        "products.html",
        products=Product.query.order_by(Product.id).all()
    )


# --------------------------------------------------
# ADD TO CART
# --------------------------------------------------

@app.post("/add-to-cart/<int:product_id>")
def add_to_cart(product_id):
    product = db.session.get(Product, product_id)

    if not product:
        flash("Product not found.", "danger")
        return redirect(url_for("products"))

    cart_data = session.get("cart", {})
    key = str(product_id)

    try:
        quantity = int(cart_data.get(key, 0))
    except (TypeError, ValueError):
        quantity = 0

    if quantity >= 20:
        flash("Maximum quantity is 20 per product.", "warning")
    else:
        cart_data[key] = quantity + 1
        session["cart"] = cart_data
        flash("Added to cart.", "success")

    return redirect(url_for("cart"))


# --------------------------------------------------
# CART
# --------------------------------------------------

@app.route("/cart")
def cart():
    cart_items = []
    total = 0.0

    for key, qty in session.get("cart", {}).items():
        try:
            product_id = int(key)
            quantity = int(qty)
        except (TypeError, ValueError):
            continue

        product = db.session.get(Product, product_id)

        if product and 1 <= quantity <= 20:
            subtotal = round(product.price * quantity, 2)
            total += subtotal

            cart_items.append({
                "product": product,
                "quantity": quantity,
                "subtotal": subtotal
            })

    return render_template(
        "cart.html",
        cart_items=cart_items,
        total=round(total, 2)
    )


# --------------------------------------------------
# REMOVE FROM CART
# --------------------------------------------------

@app.post("/remove-from-cart/<int:product_id>")
def remove_from_cart(product_id):
    cart_data = session.get("cart", {})
    cart_data.pop(str(product_id), None)
    session["cart"] = cart_data

    flash("Item removed from cart.", "info")
    return redirect(url_for("cart"))


# --------------------------------------------------
# CHECKOUT
# --------------------------------------------------

@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    guard = login_required_redirect()

    if guard:
        return guard

    items = []
    total = 0.0

    for key, qty in session.get("cart", {}).items():
        try:
            product_id = int(key)
            quantity = int(qty)
        except (TypeError, ValueError):
            continue

        product = db.session.get(Product, product_id)

        if product and 1 <= quantity <= 20:
            items.append({
                "product_id": product.id,
                "name": product.name,
                "quantity": quantity,
                "price": product.price
            })

            total += product.price * quantity

    if not items:
        flash("Your cart is empty.", "warning")
        return redirect(url_for("products"))

    total = round(total, 2)

    if request.method == "POST":
        try:
            order = Order(
                user_id=session["user_id"],
                total=total,
                items=json.dumps(items)
            )

            db.session.add(order)
            db.session.commit()

            session["cart"] = {}

            send_aws_notification(
                f"New GenNext order placed. Order ID: {order.id}"
            )

            return redirect(
                url_for("order_success", order_id=order.id)
            )

        except Exception:
            db.session.rollback()
            app.logger.exception("Checkout failed")
            flash("Order could not be placed. Please try again.", "danger")

    return render_template(
        "checkout.html",
        items=items,
        total=total
    )


# --------------------------------------------------
# ORDER SUCCESS
# --------------------------------------------------

@app.route("/order-success/<int:order_id>")
def order_success(order_id):
    guard = login_required_redirect()

    if guard:
        return guard

    order = db.session.get(Order, order_id)

    if not order or order.user_id != session["user_id"]:
        flash("Order not found.", "danger")
        return redirect(url_for("orders"))

    return render_template(
        "order_success.html",
        order=order
    )


# --------------------------------------------------
# ORDER HISTORY
# --------------------------------------------------

@app.route("/orders")
def orders():
    guard = login_required_redirect()

    if guard:
        return guard

    records = Order.query.filter_by(
        user_id=session["user_id"]
    ).order_by(
        Order.created_at.desc()
    ).all()

    return render_template(
        "orders.html",
        orders=records
    )


# --------------------------------------------------
# ERROR HANDLING
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(_error):
    flash("File is too large. Maximum upload size is 5 MB.", "danger")
    return redirect(url_for("upload_resume"))


@app.errorhandler(404)
def page_not_found(_error):
    return render_template("404.html"), 404


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

with app.app_context():
    db.create_all()

    if Product.query.count() == 0:
        db.session.add_all([
            Product(
                name="Resume Analysis",
                description="Resume skill-match screening service.",
                price=199,
                image=""
            ),
            Product(
                name="Career Assessment",
                description="A structured career assessment service.",
                price=299,
                image=""
            ),
            Product(
                name="Recruitment Package",
                description="A candidate screening starter package.",
                price=499,
                image=""
            ),
        ])

        db.session.commit()


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"
    )
