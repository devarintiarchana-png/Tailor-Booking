# TailorBooking — Cloud Tailoring & Appointment Management App

**TailorBooking** is a beginner-friendly Flask web application designed to teach AWS resource creation, service integration, and EC2 deployment. Customers can book tailoring appointments, view measurements, track order status and delivery schedules, and submit feedback or issues. Administrators assign tailors (with schedule conflict checks) and resolve issues, while tailors record measurements and update order progress.

## AWS Architecture & Services Used
- **Amazon EC2** (`t2.micro` / `t3.micro`, Amazon Linux 2023): Hosts the Flask app using Gunicorn on port `8000`.
- **Amazon DynamoDB** (On-demand, `ap-southeast-1`):
  - `TailorBooking_Users` (Partition Key: `email`, String)
  - `TailorBooking_Orders` (Partition Key: `order_id`, String)
- **AWS IAM**: EC2 Instance Role (`TailorBooking-EC2-Role`) with least-privilege permissions for DynamoDB and SNS—no AWS access keys stored in code.
- **Amazon SNS**: Standard topic (`TailorBooking-Notifications`) for automated non-sensitive booking and status notifications to a confirmed test email subscriber.

## Repository Structure

    TailorBooking/
    ├── templates/
    │   ├── index.html
    │   ├── login.html
    │   ├── register.html
    │   ├── dashboard.html
    │   └── order_detail.html
    ├── app.py
    ├── requirements.txt
    ├── README.md
    └── .gitignore

## Quick Setup on Amazon Linux 2023 (EC2)
1. **Install dependencies and clone the repository:**

       sudo dnf update -y
       sudo dnf install -y git python3 python3-pip
       git clone https://github.com/<YOUR_GITHUB_USERNAME>/TailorBooking.git
       cd TailorBooking

2. **Create a Python virtual environment and install packages:**

       python3 -m venv venv
       source venv/bin/activate
       pip install -r requirements.txt

3. **Configure environment variables:**

       export FLASK_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
       export AWS_REGION=ap-southeast-1
       export DYNAMODB_USERS_TABLE=TailorBooking_Users
       export DYNAMODB_ORDERS_TABLE=TailorBooking_Orders
       export SNS_TOPIC_ARN=arn:aws:sns:ap-southeast-1:<YOUR_ACCOUNT_ID>:TailorBooking-Notifications

4. **Run the application with Gunicorn:**

       gunicorn --bind 0.0.0.0:8000 app:app

   Open `http://<YOUR_EC2_PUBLIC_IP>:8000` in your browser. Press `Ctrl+C` in the terminal to stop the server.

## Important Security & Lab Notes
- **First-Time Setup:** Visit `/setup` to create the initial Administrator account. `/setup` locks automatically once an admin exists.
- **Shared SNS Topic:** All confirmed email subscribers on `TailorBooking-Notifications` receive every published message. Use a confirmed test email address; the app intentionally omits customer names, emails, and measurements from SNS messages.
- **HTTP Lab Notice:** This student lab uses synthetic sample data over HTTP on port `8000`. Real-world production deployments require HTTPS (e.g., behind an Application Load Balancer or Nginx TLS proxy) with `SESSION_COOKIE_SECURE=True`.
