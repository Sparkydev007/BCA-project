"""API route for static phishing URL analysis.

Never fetches, crawls, pings, or resolves user-submitted URLs.
"""

from flask import Blueprint, jsonify, request

from services.phishing_analyzer import analyze_url

phishing_bp = Blueprint("phishing", __name__)


@phishing_bp.route("/api/analyze-url", methods=["POST"])
def analyze_url_endpoint():
    if not request.is_json:
        return jsonify({"error": "Request body must be valid JSON."}), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "url" not in data:
        return jsonify({"error": "Missing 'url' field in JSON body."}), 400

    raw_url = data.get("url")
    if not isinstance(raw_url, str):
        return jsonify({"error": "'url' must be a string."}), 400

    try:
        result = analyze_url(raw_url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result), 200
