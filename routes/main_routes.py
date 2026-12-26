"""Page rendering routes for the Cybersecurity Toolkit."""

from flask import Blueprint, render_template

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    return render_template("index.html")


@main_bp.route("/password-checker")
def password_checker():
    return render_template("password_checker.html")


@main_bp.route("/phishing-detector")
def phishing_detector():
    return render_template("phishing_detector.html")


@main_bp.route("/safety-tips")
def safety_tips():
    return render_template("safety_tips.html")


@main_bp.route("/about")
def about():
    return render_template("about.html")
