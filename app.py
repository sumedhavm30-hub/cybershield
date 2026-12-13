
import os

from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

from url_analyser import analyse_url
from network_analyser import analyse_network_logs
from database import (
    create_table,
    save_url_analysis,
    get_url_history,
    save_latest_network_file,
    get_latest_network_file
)


app = Flask(__name__)

create_table()

latest_network_file = get_latest_network_file()


# DASHBOARD PAGE
@app.route("/dashboard")
def dashboard():

    network_data = analyse_network_logs(latest_network_file)
    network_findings = network_data["warnings"]

    url_history = get_url_history()
    recent_scans = url_history[:5]

    total_scans = len(url_history)

    high_risk = sum(
        1 for scan in url_history
        if scan["severity"].lower() == "high"
    )

    medium_risk = sum(
        1 for scan in url_history
        if scan["severity"].lower() == "medium"
    )

    low_risk = sum(
        1 for scan in url_history
        if scan["severity"].lower() == "low"
    )

    return render_template(
        "dashboard.html",
        total_logs=network_data["total_logs"],
        denied_connections=network_data["denied_connections"],
        network_severity=network_data["severity"],
        total_scans=total_scans,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        recent_scans=recent_scans,
        network_findings=network_findings
    )


# SCAN HISTORY PAGE
@app.route("/history")
def history():

    scans = get_url_history()

    return render_template(
        "history.html",
        scans=scans
    )


# HOME PAGE - URL ANALYSIS
@app.route("/", methods=["GET", "POST"])
def home():

    analysis = None

    if request.method == "POST":

        url = request.form.get("url", "").strip()

        if url:

            analysis = analyse_url(url)

            if analysis["valid"]:

                save_url_analysis(
                    url,
                    analysis["hostname"],
                    analysis["score"],
                    analysis["severity"]
                )

    return render_template(
        "index.html",
        analysis=analysis
    )


# NETWORK LOG ANALYSIS PAGE
@app.route("/network-analysis", methods=["GET", "POST"])
def network_analysis():

    global latest_network_file

    file_path = latest_network_file
    error = None
    analysis = None

    if request.method == "POST":

        uploaded_file = request.files.get("network_file")

        if not uploaded_file or uploaded_file.filename == "":
            error = "Please select a CSV file."

        elif not uploaded_file.filename.lower().endswith(".csv"):
            error = "Only CSV files are allowed."

        else:
            filename = secure_filename(uploaded_file.filename)

            upload_folder = os.path.join(app.root_path, "uploads")
            os.makedirs(upload_folder, exist_ok=True)

            file_path = os.path.join(upload_folder, filename)
            uploaded_file.save(file_path)

        if error is None:
            try:
                analysis = analyse_network_logs(file_path)
                latest_network_file = file_path
                save_latest_network_file(file_path)

            except (ValueError, OSError) as e:
                error = str(e)

    else:
        try:
            analysis = analyse_network_logs(file_path)

        except (ValueError, OSError) as e:
            error = str(e)

    return render_template(
        "network.html",
        analysis=analysis,
        error=error
    )


# RUN THE APPLICATION
if __name__ == "__main__":

    app.run(debug=True)
