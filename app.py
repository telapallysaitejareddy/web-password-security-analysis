from flask import Flask, render_template, request, jsonify
from password_analyzer import analyze_password
from threat_detector import detect_threats

app = Flask(__name__)

# ---------------- THREAT LOG STORAGE ----------------
threat_logs = []

# ---------------- SETTINGS STORAGE ----------------
settings = {
    "length": 14,
    "symbols": True,
    "numbers": True
}


# ---------------- DASHBOARD ----------------

@app.route("/")
def home():
    return render_template("index.html")


# ---------------- PASSWORD CHECK ----------------

@app.route("/check_password", methods=["POST"])
def check_password():

    data = request.get_json()
    password = data["password"]

    # analyze password
    result = analyze_password(password)

    # detect threats
    threats = detect_threats(password)

    # store weak password logs
    if result["strength"] <= 1:
        threat_logs.append({
            "password": password,
            "reason": "Weak password detected"
        })

    return jsonify({
        "strength": result["strength"],
        "entropy": result["entropy"],
        "crack_time": result["crack_time"],
        "suggestions": result["suggestions"] + threats
    })


# ---------------- LIVE ANALYZER PAGE ----------------

@app.route("/live")
def live_analyzer():
    return render_template("live.html")


# ---------------- THREAT LOGS PAGE ----------------

@app.route("/logs")
def logs():
    return render_template("logs.html", logs=threat_logs)


# ---------------- SETTINGS PAGE ----------------

@app.route("/settings")
def settings_page():
    return render_template("settings.html")


# ---------------- GET SETTINGS API ----------------

@app.route("/get_settings")
def get_settings():
    return jsonify(settings)


# ---------------- SAVE SETTINGS API ----------------

@app.route("/save_settings", methods=["POST"])
def save_settings():
    data = request.get_json()

    settings["length"] = int(data["length"])
    settings["symbols"] = data["symbols"]
    settings["numbers"] = data["numbers"]

    return jsonify({"status": "saved"})


# ---------------- RUN SERVER ----------------

if __name__ == "__main__":
    app.run(debug=True)