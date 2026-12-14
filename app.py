
from flask import Flask, jsonify, request, render_template

from analyzer import analyze, generate_password

app = Flask(__name__)


# Prevent browsers from caching password-related responses
@app.after_request
def no_store(response):
    response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------
# HOME PAGE
# --------------------------------

@app.get("/")
def home():
    return render_template("index.html")


# --------------------------------
# HEALTH CHECK API
# --------------------------------

@app.get("/health")
def health():
    return jsonify(status="ok")


# --------------------------------
# PASSWORD ANALYSIS API
# --------------------------------

@app.post("/analyze")
def analyze_route():
    data = request.get_json(silent=True) or {}

    password = data.get("password")

    if not isinstance(password, str) or len(password) > 256:
        return jsonify(
            error="'password' must be a string up to 256 characters"
        ), 400

    result = analyze(password)

    return jsonify(result.to_dict())


# --------------------------------
# PASSWORD GENERATOR API
# --------------------------------

@app.get("/generate")
def generate_route():
    length = request.args.get("length", default=16, type=int)

    length = max(1, min(length, 128))

    password = generate_password(length)

    return jsonify(password=password)


# --------------------------------
# RUN FLASK APPLICATION
# --------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

