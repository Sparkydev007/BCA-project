"""API route for password strength analysis.

Passwords are never logged, stored, or returned in responses.
"""

from flask import Blueprint, jsonify, request

from services.password_analyzer import analyze_password

password_bp = Blueprint("password", __name__)


@password_bp.route("/api/check-password", methods=["POST"])
def check_password():
    if not request.is_json:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "password" not in data:
        return jsonify({"error": "Missing 'password' field in JSON body."}), 400

    password = data.get("password")
    if not isinstance(password, str):
        return jsonify({"error": "'password' must be a string."}), 400

    if len(password) > 512:
        return jsonify({"error": "Password input exceeds maximum allowed length (512 characters)."}), 400

    result = analyze_password(password)
    return jsonify(result), 200
