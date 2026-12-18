import hmac
import logging
import os
import re
import secrets
from datetime import date, datetime, timezone
from functools import wraps

import boto3
from boto3.dynamodb.conditions import Attr
from botocore.exceptions import BotoCoreError, ClientError
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Configuration (via environment variables; never hardcode AWS keys)
# ---------------------------------------------------------------------------
AWS_REGION = os.environ.get("AWS_REGION", "ap-southeast-1").strip() or "ap-southeast-1"
USERS_TABLE_NAME = (
    os.environ.get("DYNAMODB_USERS_TABLE", "TailorBooking_Users").strip()
    or "TailorBooking_Users"
)
ORDERS_TABLE_NAME = (
    os.environ.get("DYNAMODB_ORDERS_TABLE", "TailorBooking_Orders").strip()
    or "TailorBooking_Orders"
)
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

app = Flask(__name__)

# Note: In production behind HTTPS, also set SESSION_COOKIE_SECURE = True.
_secret_key = os.environ.get("FLASK_SECRET_KEY", "").strip()
if not _secret_key:
    _secret_key = secrets.token_hex(32)
    logging.warning(
        "FLASK_SECRET_KEY is not set. Using a temporary runtime key; "
        "set FLASK_SECRET_KEY in production so sessions persist."
    )

app.config.update(
    SECRET_KEY=_secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tailorbooking")

# ---------------------------------------------------------------------------
# Domain Constants
# ---------------------------------------------------------------------------
SERVICE_TYPES = [
    "Suit Tailoring",
    "Dress Alteration",
    "Shirt & Trouser Fitting",
    "Bridal / Formal Wear",
    "Custom Stitching",
]

TIME_SLOTS = [
    "09:00 AM",
    "11:00 AM",
    "02:00 PM",
    "04:00 PM",
]

ORDER_STATUSES = [
    "Booked",
    "Measured",
    "In Progress",
    "Ready for Fitting",
    "Scheduled for Delivery",
    "Completed",
    "Cancelled",
]

DELIVERY_METHODS = [
    "Store Pickup",
    "Local Delivery",
]

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# ---------------------------------------------------------------------------
# AWS Clients & Helpers (uses EC2 IAM Role or default AWS credential chain)
# ---------------------------------------------------------------------------
def get_dynamodb_tables():
    """Return DynamoDB Table resources for users and orders."""
    dynamodb = boto3.resource("dynamodb", region_name=AWS_REGION)
    return dynamodb.Table(USERS_TABLE_NAME), dynamodb.Table(ORDERS_TABLE_NAME)


def get_sns_client():
    """Return a Boto3 SNS client."""
    return boto3.client("sns", region_name=AWS_REGION)


def scan_all(table, filter_expression=None):
    """Scan an entire DynamoDB table with pagination handling."""
    items = []
    kwargs = {}
    if filter_expression is not None:
        kwargs["FilterExpression"] = filter_expression

    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            break
        kwargs["ExclusiveStartKey"] = last_key
    return items


def admin_exists():
    """Check whether at least one admin user exists in DynamoDB."""
    users_table, _ = get_dynamodb_tables()
    admins = scan_all(users_table, Attr("role").eq("admin"))
    return len(admins) > 0


def publish_sns_notification(subject, message):
    """Publish a non-sensitive notification to the configured SNS topic.

    Note for students: A single shared SNS topic delivers to every confirmed
    email subscriber on that topic. Never include customer PII (names, emails,
    addresses, or measurements) in shared-topic messages.
    """
    if not SNS_TOPIC_ARN:
        return False, "SNS_TOPIC_ARN is not configured; notification skipped."
    try:
        sns = get_sns_client()
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message,
        )
        return True, "SNS notification sent to confirmed subscribers."
    except (ClientError, BotoCoreError) as exc:
        logger.warning("SNS publish failed: %s", exc)
        return False, f"SNS notification failed: {exc}"


# ---------------------------------------------------------------------------
# Security: CSRF Protection & Auth Decorators
# ---------------------------------------------------------------------------
def generate_csrf_token():
    """Return the per-session CSRF token, creating one if needed."""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


app.jinja_env.globals["csrf_token"] = generate_csrf_token


def verify_csrf():
    """Validate CSRF token on state-changing POST requests."""
    expected = session.get("_csrf_token", "")
    submitted = request.form.get("csrf_token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(400, description="Invalid or missing CSRF token. Please refresh and try again.")


def login_required(view):
    """Require an authenticated user in session."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_email" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*allowed_roles):
    """Require the authenticated user to hold one of the allowed roles."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("user_role") not in allowed_roles:
                abort(403, description="You do not have permission to perform this action.")
            return view(*args, **kwargs)
        return wrapped
    return decorator


def utc_now_iso():
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def parse_date_yyyy_mm_dd(value):
    """Parse YYYY-MM-DD string into a date object, or return None."""
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d").date()
    except (ValueError, AttributeError):
        return None


def can_access_order(order):
    """Enforce server-side ownership and role access for a single order."""
    role = session.get("user_role")
    email = session.get("user_email")
    if role == "admin":
        return True
    if role == "tailor" and order.get("tailor_email") == email:
        return True
    if role == "customer" and order.get("customer_email") == email:
        return True
    return False


# ---------------------------------------------------------------------------
# Public Routes: Home, Setup, Register, Login, Logout
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Landing page showing service catalog and quick navigation."""
    has_admin = True
    aws_error = None
    try:
        has_admin = admin_exists()
    except (ClientError, BotoCoreError) as exc:
        aws_error = f"Unable to connect to DynamoDB ({USERS_TABLE_NAME}): {exc}"

    return render_template(
        "index.html",
        service_types=SERVICE_TYPES,
        time_slots=TIME_SLOTS,
        order_statuses=ORDER_STATUSES,
        has_admin=has_admin,
        aws_error=aws_error,
    )


@app.route("/setup", methods=["GET", "POST"])
def setup():
    """One-time initial admin setup, active only when no admin exists."""
    try:
        if admin_exists():
            flash("Initial admin setup is already complete. Please log in.", "info")
            return redirect(url_for("login"))
    except (ClientError, BotoCoreError) as exc:
        flash(f"AWS DynamoDB error during setup check: {exc}", "danger")
        return redirect(url_for("index"))

    if request.method == "POST":
        verify_csrf()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or len(full_name) > 80:
            flash("Please enter a valid full name (1-80 characters).", "danger")
        elif not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
        elif password != confirm_password:
            flash("Passwords do not match.", "danger")
        else:
            users_table, _ = get_dynamodb_tables()
            try:
                if admin_exists():
                    flash("An admin account already exists.", "warning")
                    return redirect(url_for("login"))

                users_table.put_item(
                    Item={
                        "email": email,
                        "user_id": f"USR-{secrets.token_hex(4).upper()}",
                        "full_name": full_name,
                        "role": "admin",
                        "specialty": "Administration",
                        "password_hash": generate_password_hash(password),
                        "created_at": utc_now_iso(),
                    },
                    ConditionExpression="attribute_not_exists(email)",
                )
                flash("Admin account created! You can now log in.", "success")
                return redirect(url_for("login"))
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    flash("An account with that email already exists.", "danger")
                else:
                    flash(f"DynamoDB error: {exc}", "danger")
            except BotoCoreError as exc:
                flash(f"AWS connection error: {exc}", "danger")

    return render_template("register.html", mode="setup")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Public registration for Customer accounts only."""
    if "user_email" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        verify_csrf()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not full_name or len(full_name) > 80:
            flash("Please enter a valid full name (1-80 characters).", "danger")
        elif not EMAIL_RE.match(email):
            flash("Please enter a valid email address.", "danger")
        elif len(password) < 8:
            flash("Password must be at least 8 characters long.", "danger")
        elif password != confirm_password:
            flash("Passwords do not match.", "danger")
        else:
            users_table, _ = get_dynamodb_tables()
            try:
                users_table.put_item(
                    Item={
                        "email": email,
                        "user_id": f"USR-{secrets.token_hex(4).upper()}",
                        "full_name": full_name,
                        "role": "customer",
                        "specialty": "",
                        "password_hash": generate_password_hash(password),
                        "created_at": utc_now_iso(),
                    },
                    ConditionExpression="attribute_not_exists(email)",
                )
                flash("Registration successful! Please log in.", "success")
                return redirect(url_for("login"))
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    flash("An account with this email already exists.", "danger")
                else:
                    flash(f"DynamoDB error: {exc}", "danger")
            except BotoCoreError as exc:
                flash(f"AWS connection error: {exc}", "danger")

    return render_template("register.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing Customer, Tailor, or Admin."""
    if "user_email" in session:
        return redirect(url_for("dashboard"))

    has_admin = True
    try:
        has_admin = admin_exists()
    except (ClientError, BotoCoreError):
        pass

    if request.method == "POST":
        verify_csrf()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("login.html", has_admin=has_admin)

        users_table, _ = get_dynamodb_tables()
        try:
            resp = users_table.get_item(Key={"email": email})
            user = resp.get("Item")
            if user and check_password_hash(user.get("password_hash", ""), password):
                session.clear()
                session["user_email"] = user["email"]
                session["user_name"] = user.get("full_name", user["email"])
                session["user_role"] = user.get("role", "customer")
                session["_csrf_token"] = secrets.token_urlsafe(32)
                flash(f"Welcome back, {session['user_name']}!", "success")
                return redirect(url_for("dashboard"))
            flash("Invalid email or password.", "danger")
        except (ClientError, BotoCoreError) as exc:
            flash(f"Unable to sign in due to AWS error: {exc}", "danger")

    return render_template("login.html", has_admin=has_admin)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Clear the user session (POST with CSRF)."""
    verify_csrf()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Authenticated Dashboard & Booking Routes
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    """Unified role-aware dashboard for Customers, Tailors, and Admins."""
    role = session.get("user_role")
    email = session.get("user_email")
    search_query = request.args.get("q", "").strip().lower()
    status_filter = request.args.get("filter", "all").strip()

    users_table, orders_table = get_dynamodb_tables()
    orders = []
    tailors = []
    stats = {"total": 0, "unassigned": 0, "in_progress": 0, "open_issues": 0}

    try:
        if role == "customer":
            orders = scan_all(orders_table, Attr("customer_email").eq(email))
        elif role == "tailor":
            orders = scan_all(orders_table, Attr("tailor_email").eq(email))
        elif role == "admin":
            orders = scan_all(orders_table)
            tailors = scan_all(users_table, Attr("role").eq("tailor"))
            tailors.sort(key=lambda t: t.get("full_name", "").lower())

            stats["total"] = len(orders)
            stats["unassigned"] = sum(
                1 for o in orders if not o.get("tailor_email") and o.get("status") != "Cancelled"
            )
            stats["in_progress"] = sum(
                1
                for o in orders
                if o.get("status") in ("Measured", "In Progress", "Ready for Fitting", "Scheduled for Delivery")
            )
            stats["open_issues"] = sum(1 for o in orders if o.get("issue_status") == "Open")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error loading dashboard data from DynamoDB: {exc}", "danger")

    # Apply search & filter in memory for simplicity
    if search_query:
        orders = [
            o
            for o in orders
            if search_query in o.get("order_id", "").lower()
            or search_query in o.get("service_type", "").lower()
            or search_query in o.get("customer_name", "").lower()
        ]

    if role == "admin" and status_filter != "all":
        if status_filter == "unassigned":
            orders = [o for o in orders if not o.get("tailor_email") and o.get("status") != "Cancelled"]
        elif status_filter == "open_issues":
            orders = [o for o in orders if o.get("issue_status") == "Open"]
        elif status_filter in ORDER_STATUSES:
            orders = [o for o in orders if o.get("status") == status_filter]

    orders.sort(key=lambda o: o.get("created_at", ""), reverse=True)

    return render_template(
        "dashboard.html",
        orders=orders,
        tailors=tailors,
        stats=stats,
        service_types=SERVICE_TYPES,
        time_slots=TIME_SLOTS,
        order_statuses=ORDER_STATUSES,
        today_str=date.today().strftime("%Y-%m-%d"),
        search_query=search_query,
        status_filter=status_filter,
        sns_configured=bool(SNS_TOPIC_ARN),
    )


@app.route("/book", methods=["POST"])
@role_required("customer")
def book_appointment():
    """Create a new tailoring appointment and publish SNS confirmation."""
    verify_csrf()
    service_type = request.form.get("service_type", "").strip()
    appt_date_str = request.form.get("appointment_date", "").strip()
    time_slot = request.form.get("time_slot", "").strip()
    notes = request.form.get("notes", "").strip()

    appt_date = parse_date_yyyy_mm_dd(appt_date_str)
    if service_type not in SERVICE_TYPES:
        flash("Please choose a valid tailoring service.", "danger")
        return redirect(url_for("dashboard"))
    if not appt_date or appt_date < date.today():
        flash("Appointment date must be today or a future date.", "danger")
        return redirect(url_for("dashboard"))
    if time_slot not in TIME_SLOTS:
        flash("Please choose a valid time slot.", "danger")
        return redirect(url_for("dashboard"))
    if len(notes) > 300:
        flash("Notes must be 300 characters or fewer.", "danger")
        return redirect(url_for("dashboard"))

    _, orders_table = get_dynamodb_tables()
    customer_email = session["user_email"]
    customer_name = session["user_name"]

    try:
        # Prevent duplicate active booking for the same customer, date, and time slot
        existing = scan_all(
            orders_table,
            Attr("customer_email").eq(customer_email)
            & Attr("appointment_date").eq(appt_date_str)
            & Attr("time_slot").eq(time_slot)
            & Attr("status").ne("Cancelled"),
        )
        if existing:
            flash(
                f"Scheduling conflict: You already have an active appointment on {appt_date_str} at {time_slot}.",
                "danger",
            )
            return redirect(url_for("dashboard"))

        order_id = f"ORD-{date.today().strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
        now_iso = utc_now_iso()
        orders_table.put_item(
            Item={
                "order_id": order_id,
                "customer_email": customer_email,
                "customer_name": customer_name,
                "service_type": service_type,
                "appointment_date": appt_date_str,
                "time_slot": time_slot,
                "notes": notes,
                "tailor_email": "",
                "tailor_name": "Unassigned",
                "measurements": {
                    "chest_in": "",
                    "waist_in": "",
                    "hip_in": "",
                    "length_in": "",
                    "measurement_notes": "",
                },
                "status": "Booked",
                "delivery_date": "",
                "delivery_method": "",
                "feedback_rating": "",
                "feedback_comment": "",
                "issue_status": "None",
                "admin_resolution": "",
                "created_at": now_iso,
                "updated_at": now_iso,
            },
            ConditionExpression="attribute_not_exists(order_id)",
        )
    except (ClientError, BotoCoreError) as exc:
        flash(f"Failed to save booking to DynamoDB: {exc}", "danger")
        return redirect(url_for("dashboard"))

    # Publish non-sensitive booking confirmation to shared SNS topic
    sns_subject = f"TailorBooking Confirmation: {order_id}"
    sns_message = (
        f"New TailorBooking appointment confirmed.\n\n"
        f"Order ID: {order_id}\n"
        f"Service: {service_type}\n"
        f"Appointment Date: {appt_date_str}\n"
        f"Time Slot: {time_slot}\n"
        f"Status: Booked\n\n"
        f"(Shared lab topic notice: No private customer details included.)"
    )
    ok, sns_info = publish_sns_notification(sns_subject, sns_message)
    if ok:
        flash(f"Appointment {order_id} booked! {sns_info}", "success")
    else:
        flash(f"Appointment {order_id} saved in DynamoDB, but {sns_info}", "warning")

    return redirect(url_for("dashboard"))


@app.route("/admin/create-tailor", methods=["POST"])
@role_required("admin")
def create_tailor():
    """Allow an Admin to register a new Tailor account."""
    verify_csrf()
    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    specialty = request.form.get("specialty", "").strip() or "General Tailoring"
    password = request.form.get("password", "")

    if not full_name or len(full_name) > 80:
        flash("Tailor name must be between 1 and 80 characters.", "danger")
        return redirect(url_for("dashboard"))
    if not EMAIL_RE.match(email):
        flash("Please enter a valid tailor email address.", "danger")
        return redirect(url_for("dashboard"))
    if len(password) < 8:
        flash("Tailor password must be at least 8 characters.", "danger")
        return redirect(url_for("dashboard"))

    users_table, _ = get_dynamodb_tables()
    try:
        users_table.put_item(
            Item={
                "email": email,
                "user_id": f"USR-{secrets.token_hex(4).upper()}",
                "full_name": full_name,
                "role": "tailor",
                "specialty": specialty[:60],
                "password_hash": generate_password_hash(password),
                "created_at": utc_now_iso(),
            },
            ConditionExpression="attribute_not_exists(email)",
        )
        flash(f"Tailor account created for {full_name} ({email}).", "success")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            flash("An account with this email already exists.", "danger")
        else:
            flash(f"DynamoDB error: {exc}", "danger")
    except BotoCoreError as exc:
        flash(f"AWS error: {exc}", "danger")

    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Order Detail, Assignment, Measurements, Delivery, Feedback & Resolution
# ---------------------------------------------------------------------------
@app.route("/orders/<order_id>")
@login_required
def order_detail(order_id):
    """View and manage a single order (enforces ownership and role checks)."""
    users_table, orders_table = get_dynamodb_tables()
    try:
        resp = orders_table.get_item(Key={"order_id": order_id})
        order = resp.get("Item")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error loading order: {exc}", "danger")
        return redirect(url_for("dashboard"))

    if not order:
        abort(404, description="Order not found.")
    if not can_access_order(order):
        abort(403, description="You do not have permission to view this order.")

    tailors = []
    if session.get("user_role") == "admin":
        try:
            tailors = scan_all(users_table, Attr("role").eq("tailor"))
            tailors.sort(key=lambda t: t.get("full_name", "").lower())
        except (ClientError, BotoCoreError) as exc:
            flash(f"Could not load tailors list: {exc}", "warning")

    return render_template(
        "order_detail.html",
        order=order,
        tailors=tailors,
        order_statuses=ORDER_STATUSES,
        delivery_methods=DELIVERY_METHODS,
    )


@app.route("/orders/<order_id>/assign", methods=["POST"])
@role_required("admin")
def assign_tailor(order_id):
    """Assign a tailor to an order while preventing tailor time-slot conflicts."""
    verify_csrf()
    tailor_email = request.form.get("tailor_email", "").strip().lower()
    if not tailor_email:
        flash("Please select a tailor.", "danger")
        return redirect(url_for("order_detail", order_id=order_id))

    users_table, orders_table = get_dynamodb_tables()
    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)
        if order.get("status") == "Cancelled":
            flash("Cannot assign a tailor to a cancelled order.", "danger")
            return redirect(url_for("order_detail", order_id=order_id))

        tailor = users_table.get_item(Key={"email": tailor_email}).get("Item")
        if not tailor or tailor.get("role") != "tailor":
            flash("Selected tailor account was not found.", "danger")
            return redirect(url_for("order_detail", order_id=order_id))

        # Check tailor scheduling conflict on the same date + time slot
        conflicts = scan_all(
            orders_table,
            Attr("tailor_email").eq(tailor_email)
            & Attr("appointment_date").eq(order["appointment_date"])
            & Attr("time_slot").eq(order["time_slot"])
            & Attr("status").ne("Cancelled")
            & Attr("order_id").ne(order_id),
        )
        if conflicts:
            flash(
                f"Scheduling conflict: {tailor['full_name']} already has order "
                f"{conflicts[0]['order_id']} on {order['appointment_date']} at {order['time_slot']}.",
                "danger",
            )
            return redirect(url_for("order_detail", order_id=order_id))

        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression="SET tailor_email = :te, tailor_name = :tn, updated_at = :ua",
            ExpressionAttributeValues={
                ":te": tailor["email"],
                ":tn": tailor["full_name"],
                ":ua": utc_now_iso(),
            },
        )
        flash(f"Assigned {tailor['full_name']} to order {order_id}.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error assigning tailor: {exc}", "danger")

    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<order_id>/measurements", methods=["POST"])
@role_required("admin", "tailor")
def update_measurements(order_id):
    """Record or update customer garment measurements for an assigned order."""
    verify_csrf()
    _, orders_table = get_dynamodb_tables()

    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)
        if not can_access_order(order):
            abort(403)
        if order.get("status") == "Cancelled":
            flash("Cannot update measurements for a cancelled order.", "danger")
            return redirect(url_for("order_detail", order_id=order_id))

        fields = {}
        for key in ("chest_in", "waist_in", "hip_in", "length_in"):
            raw = request.form.get(key, "").strip()
            if raw:
                try:
                    val = float(raw)
                except ValueError:
                    flash(f"Invalid numeric value for {key.replace('_', ' ')}.", "danger")
                    return redirect(url_for("order_detail", order_id=order_id))
                if val <= 0 or val > 200:
                    flash(f"{key.replace('_', ' ').title()} must be between 1 and 200 inches.", "danger")
                    return redirect(url_for("order_detail", order_id=order_id))
                fields[key] = f"{val:.1f}"
            else:
                fields[key] = ""

        fields["measurement_notes"] = request.form.get("measurement_notes", "").strip()[:300]
        new_status = "Measured" if order.get("status") == "Booked" else order.get("status")

        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression="SET measurements = :m, #st = :s, updated_at = :ua",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":m": fields,
                ":s": new_status,
                ":ua": utc_now_iso(),
            },
        )
        flash("Measurements saved successfully.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error saving measurements: {exc}", "danger")

    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<order_id>/progress", methods=["POST"])
@role_required("admin", "tailor")
def update_progress(order_id):
    """Update order status and delivery schedule, then notify via SNS."""
    verify_csrf()
    new_status = request.form.get("status", "").strip()
    delivery_date_str = request.form.get("delivery_date", "").strip()
    delivery_method = request.form.get("delivery_method", "").strip()

    if new_status not in ORDER_STATUSES:
        flash("Invalid order status selected.", "danger")
        return redirect(url_for("order_detail", order_id=order_id))
    if delivery_method and delivery_method not in DELIVERY_METHODS:
        flash("Invalid delivery method selected.", "danger")
        return redirect(url_for("order_detail", order_id=order_id))

    _, orders_table = get_dynamodb_tables()
    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)
        if not can_access_order(order):
            abort(403)

        if delivery_date_str:
            d_date = parse_date_yyyy_mm_dd(delivery_date_str)
            appt_date = parse_date_yyyy_mm_dd(order.get("appointment_date", ""))
            if not d_date:
                flash("Invalid delivery date format.", "danger")
                return redirect(url_for("order_detail", order_id=order_id))
            if appt_date and d_date < appt_date:
                flash("Delivery date cannot be earlier than the appointment date.", "danger")
                return redirect(url_for("order_detail", order_id=order_id))

        if new_status == "Scheduled for Delivery" and (not delivery_date_str or not delivery_method):
            flash("Please provide both a delivery date and delivery method.", "danger")
            return redirect(url_for("order_detail", order_id=order_id))

        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression="SET #st = :s, delivery_date = :dd, delivery_method = :dm, updated_at = :ua",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":s": new_status,
                ":dd": delivery_date_str,
                ":dm": delivery_method,
                ":ua": utc_now_iso(),
            },
        )
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error updating order progress: {exc}", "danger")
        return redirect(url_for("order_detail", order_id=order_id))

    sns_subject = f"TailorBooking Status Update: {order_id}"
    delivery_line = (
        f"Delivery: {delivery_date_str} ({delivery_method})\n"
        if delivery_date_str
        else "Delivery: Not scheduled yet\n"
    )
    sns_message = (
        f"Order status updated.\n\n"
        f"Order ID: {order_id}\n"
        f"Service: {order.get('service_type')}\n"
        f"New Status: {new_status}\n"
        f"{delivery_line}\n"
        f"(Shared lab topic notice: No private customer details included.)"
    )
    ok, sns_info = publish_sns_notification(sns_subject, sns_message)
    if ok:
        flash(f"Order updated to '{new_status}'. {sns_info}", "success")
    else:
        flash(f"Order updated to '{new_status}', but {sns_info}", "warning")

    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<order_id>/cancel", methods=["POST"])
@role_required("customer")
def cancel_order(order_id):
    """Allow a customer to cancel their own booking before tailoring starts."""
    verify_csrf()
    _, orders_table = get_dynamodb_tables()
    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)
        if not can_access_order(order):
            abort(403)
        if order.get("status") != "Booked":
            flash("Only orders in 'Booked' status can be cancelled.", "warning")
            return redirect(url_for("order_detail", order_id=order_id))

        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression="SET #st = :s, updated_at = :ua",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":s": "Cancelled", ":ua": utc_now_iso()},
        )
        flash(f"Booking {order_id} has been cancelled.", "info")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error cancelling booking: {exc}", "danger")

    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<order_id>/feedback", methods=["POST"])
@role_required("customer")
def submit_feedback(order_id):
    """Allow the owning customer to submit feedback and optionally flag an issue."""
    verify_csrf()
    rating = request.form.get("feedback_rating", "").strip()
    comment = request.form.get("feedback_comment", "").strip()
    report_issue = request.form.get("report_issue") == "yes"

    if rating not in ("1", "2", "3", "4", "5"):
        flash("Please choose a rating between 1 and 5.", "danger")
        return redirect(url_for("order_detail", order_id=order_id))
    if not comment or len(comment) > 500:
        flash("Please enter a feedback comment (1-500 characters).", "danger")
        return redirect(url_for("order_detail", order_id=order_id))

    _, orders_table = get_dynamodb_tables()
    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)
        if not can_access_order(order):
            abort(403)

        new_issue_status = "Open" if report_issue else order.get("issue_status", "None")
        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression=(
                "SET feedback_rating = :r, feedback_comment = :c, "
                "issue_status = :is, updated_at = :ua"
            ),
            ExpressionAttributeValues={
                ":r": rating,
                ":c": comment,
                ":is": new_issue_status,
                ":ua": utc_now_iso(),
            },
        )
        flash("Thank you! Your feedback has been saved.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error saving feedback: {exc}", "danger")

    return redirect(url_for("order_detail", order_id=order_id))


@app.route("/orders/<order_id>/resolve", methods=["POST"])
@role_required("admin")
def resolve_issue(order_id):
    """Allow an Admin to resolve a reported customer issue."""
    verify_csrf()
    resolution = request.form.get("admin_resolution", "").strip()
    if not resolution or len(resolution) > 500:
        flash("Please enter a resolution summary (1-500 characters).", "danger")
        return redirect(url_for("order_detail", order_id=order_id))

    _, orders_table = get_dynamodb_tables()
    try:
        order = orders_table.get_item(Key={"order_id": order_id}).get("Item")
        if not order:
            abort(404)

        orders_table.update_item(
            Key={"order_id": order_id},
            UpdateExpression="SET issue_status = :is, admin_resolution = :ar, updated_at = :ua",
            ExpressionAttributeValues={
                ":is": "Resolved",
                ":ar": resolution,
                ":ua": utc_now_iso(),
            },
        )
        flash(f"Issue on order {order_id} marked as Resolved.", "success")
    except (ClientError, BotoCoreError) as exc:
        flash(f"Error resolving issue: {exc}", "danger")

    return redirect(url_for("order_detail", order_id=order_id))


# ---------------------------------------------------------------------------
# Simple Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def handle_http_error(err):
    """Render friendly error pages with accurate HTTP status codes."""
    code = getattr(err, "code", 400)
    message = getattr(err, "description", "Request could not be completed.")
    back_url = url_for("dashboard") if "user_email" in session else url_for("index")
    back_label = "Return to Dashboard" if "user_email" in session else "Return Home"
    html = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Error {{ code }} — TailorBooking</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: #f6f7fb; color: #1f2937; margin: 0; padding: 40px 20px; }
  .box { max-width: 520px; margin: 40px auto; background: #fff; border: 1px solid #e5e7eb;
         border-radius: 10px; padding: 24px; }
  h1 { margin-top: 0; color: #991b1b; font-size: 1.4rem; }
  a { display: inline-block; margin-top: 14px; padding: 9px 15px; background: #1d4ed8;
      color: #fff; text-decoration: none; border-radius: 6px; font-weight: 600; }
</style></head>
<body><div class="box">
  <h1>Error {{ code }}</h1>
  <p>{{ message }}</p>
  <a href="{{ back_url }}">{{ back_label }}</a>
</div></body></html>"""
    return render_template_string(html, code=code, message=message, back_url=back_url, back_label=back_label), code


if __name__ == "__main__":
    # For temporary lab testing only (debug disabled). Use Gunicorn on EC2.
    app.run(host="0.0.0.0", port=8000, debug=False)
