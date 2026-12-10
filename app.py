from flask import Flask, request, render_template_string, Response, redirect, url_for
from detector import analyze_url
from datetime import datetime, timezone, timedelta
import sqlite3
import csv
import io

app = Flask(__name__)

IST = timezone(timedelta(hours=5, minutes=30))
DATABASE = "history.db"


# ---------------- SECURITY RECOMMENDATIONS ----------------

def get_recommendation(risk):

    recommendations = {
        "LOW": (
            "No suspicious indicators detected. "
            "Still verify the website before sharing personal information."
        ),

        "MEDIUM": (
            "Be cautious. Avoid entering passwords, banking details "
            "or personal information until the website is verified."
        ),

        "HIGH": (
            "High-risk URL detected. Do not visit this website "
            "or share personal information."
        ),

        "INVALID": (
            "The URL format is invalid. Check the address "
            "and enter a valid website URL."
        )
    }

    return recommendations.get(
        risk,
        "Unable to generate a recommendation."
    )


# ---------------- DATABASE ----------------

def get_connection():
    return sqlite3.connect(DATABASE)


def initialize_database():

    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            risk TEXT,
            score INTEGER,
            reasons TEXT,
            scan_time TEXT
        )
    """)

    columns = [
        row[1] for row in
        conn.execute("PRAGMA table_info(scans)").fetchall()
    ]

    if "reasons" not in columns:
        conn.execute("ALTER TABLE scans ADD COLUMN reasons TEXT")

    if "scan_time" not in columns:
        conn.execute("ALTER TABLE scans ADD COLUMN scan_time TEXT")

    conn.commit()
    conn.close()


# Initialize database when the application starts,
# including when started through Gunicorn on Render.
initialize_database()


# ---------------- SAVE SCAN ----------------

def save_scan(url, result):

    scan_time = datetime.now(IST).strftime(
        "%d-%m-%Y %I:%M:%S %p"
    )

    conn = get_connection()

    conn.execute("""
        INSERT INTO scans
        (url, risk, score, reasons, scan_time)
        VALUES (?, ?, ?, ?, ?)
    """, (
        url,
        result["risk"],
        result["score"],
        ", ".join(result["reasons"]),
        scan_time
    ))

    conn.commit()
    conn.close()


# ---------------- DASHBOARD DATA ----------------

def get_dashboard_data():

    conn = get_connection()

    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    low = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE risk='LOW'"
    ).fetchone()[0]

    medium = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE risk='MEDIUM'"
    ).fetchone()[0]

    high = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE risk='HIGH'"
    ).fetchone()[0]

    invalid = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE risk='INVALID'"
    ).fetchone()[0]

    history = conn.execute("""
        SELECT url, risk, score, reasons, scan_time
        FROM scans
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()

    conn.close()

    counts = {
        "LOW": low,
        "MEDIUM": medium,
        "HIGH": high,
        "INVALID": invalid
    }

    maximum = max(counts.values()) if total > 0 else 1

    bars = {
        risk: (count / maximum) * 100
        for risk, count in counts.items()
    }

    return total, low, medium, high, invalid, history, counts, bars


# ---------------- HTML PAGE ----------------

HTML = """
<!DOCTYPE html>
<html>
<head>

    <title>PhishGuard - URL Security Scanner</title>

    <meta name="viewport" content="width=device-width, initial-scale=1">

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f3f6fb;
            margin: 0;
            padding: 20px;
            color: #222;
        }

        .container {
            max-width: 1150px;
            margin: auto;
        }

        .header {
            background: #172554;
            color: white;
            padding: 25px;
            border-radius: 12px;
            text-align: center;
            margin-bottom: 20px;
        }

        .header h1 {
            margin: 0;
        }

        .card {
            background: white;
            padding: 22px;
            border-radius: 12px;
            margin-bottom: 20px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.06);
        }

        input[type=text] {
            width: 75%;
            padding: 13px;
            border: 1px solid #ccc;
            border-radius: 6px;
            font-size: 15px;
        }

        button {
            padding: 12px 18px;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            font-weight: bold;
            margin: 4px;
        }

        .scan-btn {
            background: #2563eb;
            color: white;
        }

        .demo-btn {
            background: #e2e8f0;
            color: #172554;
        }

        .export-btn {
            background: #15803d;
            color: white;
        }

        .clear-btn {
            background: #dc2626;
            color: white;
        }

        .dashboard {
            display: grid;
            grid-template-columns: repeat(5, 1fr);
            gap: 12px;
        }

        .stat {
            background: white;
            padding: 18px;
            border-radius: 10px;
            text-align: center;
            box-shadow: 0 2px 8px rgba(0,0,0,0.05);
        }

        .stat h2 {
            margin: 8px 0;
            font-size: 28px;
        }

        .low { color: #15803d; }
        .medium { color: #d97706; }
        .high { color: #dc2626; }
        .invalid { color: #7c3aed; }

        .result {
            border-radius: 10px;
            padding: 18px;
            margin-top: 15px;
            background: #f8fafc;
            border-left: 6px solid #64748b;
        }

        .result.LOW { border-color: #16a34a; }
        .result.MEDIUM { border-color: #d97706; }
        .result.HIGH { border-color: #dc2626; }
        .result.INVALID { border-color: #7c3aed; }

        .risk-label {
            font-size: 22px;
            font-weight: bold;
        }

        .recommendation {
            background: #eff6ff;
            border-left: 4px solid #2563eb;
            padding: 12px;
            margin-top: 15px;
            border-radius: 6px;
        }

        .bar-row {
            margin: 15px 0;
        }

        .bar-label {
            font-weight: bold;
            margin-bottom: 6px;
        }

        .bar-background {
            background: #e5e7eb;
            height: 20px;
            border-radius: 10px;
            overflow: hidden;
        }

        .bar {
            height: 20px;
            border-radius: 10px;
            min-width: 0;
        }

        .bar.LOW { background: #16a34a; }
        .bar.MEDIUM { background: #f59e0b; }
        .bar.HIGH { background: #dc2626; }
        .bar.INVALID { background: #7c3aed; }

        .table-wrapper {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 850px;
        }

        th, td {
            padding: 12px;
            border-bottom: 1px solid #ddd;
            text-align: left;
            overflow-wrap: anywhere;
        }

        th {
            background: #eaf0f8;
        }

        .risk-text.LOW {
            color: #15803d;
            font-weight: bold;
        }

        .risk-text.MEDIUM {
            color: #d97706;
            font-weight: bold;
        }

        .risk-text.HIGH {
            color: #dc2626;
            font-weight: bold;
        }

        .risk-text.INVALID {
            color: #7c3aed;
            font-weight: bold;
        }

        .actions {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 15px;
        }

        .footer {
            text-align: center;
            color: #64748b;
            padding: 20px;
        }

        @media(max-width: 750px) {

            .dashboard {
                grid-template-columns: repeat(2, 1fr);
            }

            input[type=text] {
                width: 90%;
                margin-bottom: 10px;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <!-- HEADER -->

    <div class="header">

        <h1>PhishGuard</h1>

        <p>Explainable AI-Assisted Phishing URL Risk Checker</p>

        <p>Detect suspicious URL patterns before you visit a website.</p>

    </div>


    <!-- URL SCANNER -->

    <div class="card">

        <h2>URL Security Scanner</h2>

        <form method="POST" action="/scan">

            <input
                type="text"
                name="url"
                placeholder="Enter website URL"
                value="{{ scanned_url }}"
                required
            >

            <button class="scan-btn" type="submit">
                Scan URL
            </button>

        </form>


        {% if result %}

        <div class="result {{ result.risk }}">

            <div class="risk-label {{ result.risk|lower }}">

                Risk Level: {{ result.risk }}

            </div>

            <h3>Risk Score: {{ result.score }}/100</h3>

            <h4>Analysis Details:</h4>

            <ul>

                {% for reason in result.reasons %}

                    <li>{{ reason }}</li>

                {% endfor %}

            </ul>

            <div class="recommendation">

                <h4>Security Recommendation</h4>

                <p>{{ recommendation }}</p>

            </div>

        </div>

        {% endif %}

    </div>


    <!-- DASHBOARD -->

    <h2>Dashboard Overview</h2>

    <div class="dashboard">

        <div class="stat">
            <p>Total Scans</p>
            <h2>{{ total }}</h2>
        </div>

        <div class="stat">
            <p>Low Risk</p>
            <h2 class="low">{{ low }}</h2>
        </div>

        <div class="stat">
            <p>Medium Risk</p>
            <h2 class="medium">{{ medium }}</h2>
        </div>

        <div class="stat">
            <p>High Risk</p>
            <h2 class="high">{{ high }}</h2>
        </div>

        <div class="stat">
            <p>Invalid URLs</p>
            <h2 class="invalid">{{ invalid }}</h2>
        </div>

    </div>


    <!-- RISK DISTRIBUTION -->

    <div class="card">

        <h2>Risk Distribution</h2>

        {% for risk in ["LOW", "MEDIUM", "HIGH", "INVALID"] %}

        <div class="bar-row">

            <div class="bar-label">
                {{ risk }} ({{ counts[risk] }})
            </div>

            <div class="bar-background">

                <div
                    class="bar {{ risk }}"
                    style="width: {{ bars[risk] }}%;"
                ></div>

            </div>

        </div>

        {% endfor %}

    </div>


    <!-- QUICK DEMO TESTS -->

    <div class="card">

        <h2>Quick Demo Tests</h2>

        <p>Use these sample URLs to demonstrate the scanner.</p>

        <form method="POST" action="/demo/low">

            <button class="demo-btn" type="submit">
                Test LOW Risk
            </button>

        </form>

        <form method="POST" action="/demo/medium">

            <button class="demo-btn" type="submit">
                Test MEDIUM Risk
            </button>

        </form>

        <form method="POST" action="/demo/high">

            <button class="demo-btn" type="submit">
                Test HIGH Risk
            </button>

        </form>

        <form method="POST" action="/demo/invalid">

            <button class="demo-btn" type="submit">
                Test INVALID URL
            </button>

        </form>

    </div>


    <!-- SCAN HISTORY -->

    <div class="card">

        <h2>Recent Scan History</h2>

        <div class="table-wrapper">

            <table>

                <tr>
                    <th>URL</th>
                    <th>Risk</th>
                    <th>Score</th>
                    <th>Analysis Details</th>
                    <th>Scan Date & Time (IST)</th>
                </tr>

                {% for scan in history %}

                <tr>

                    <td>{{ scan[0] }}</td>

                    <td class="risk-text {{ scan[1] }}">
                        {{ scan[1] }}
                    </td>

                    <td>{{ scan[2] }}/100</td>

                    <td>
                        {{ scan[3] or "No details available" }}
                    </td>

                    <td>
                        {{ scan[4] or "Not available" }}
                    </td>

                </tr>

                {% else %}

                <tr>
                    <td colspan="5">No scan history available.</td>
                </tr>

                {% endfor %}

            </table>

        </div>


        <div class="actions">

            <form method="GET" action="/export">

                <button class="export-btn" type="submit">
                    Download CSV Report
                </button>

            </form>

            <form
                method="POST"
                action="/clear"
                onsubmit="return confirm('Are you sure you want to delete all scan history?');"
            >

                <button class="clear-btn" type="submit">
                    Clear All History
                </button>

            </form>

        </div>

    </div>


    <!-- FOOTER -->

    <div class="footer">

        <p>PhishGuard | Nokia Ideathon 2026</p>

        <p>
            Always verify a website before sharing personal information.
        </p>

    </div>

</div>

</body>
</html>
"""


# ---------------- HOME PAGE ----------------

@app.route("/")
def home():

    (
        total,
        low,
        medium,
        high,
        invalid,
        history,
        counts,
        bars
    ) = get_dashboard_data()

    return render_template_string(
        HTML,
        total=total,
        low=low,
        medium=medium,
        high=high,
        invalid=invalid,
        history=history,
        counts=counts,
        bars=bars,
        result=None,
        recommendation=None,
        scanned_url=""
    )


# ---------------- SCAN URL ----------------

@app.route("/scan", methods=["POST"])
def scan():

    url = request.form.get("url", "")

    result = analyze_url(url)

    save_scan(url, result)

    recommendation = get_recommendation(result["risk"])

    (
        total,
        low,
        medium,
        high,
        invalid,
        history,
        counts,
        bars
    ) = get_dashboard_data()

    return render_template_string(
        HTML,
        total=total,
        low=low,
        medium=medium,
        high=high,
        invalid=invalid,
        history=history,
        counts=counts,
        bars=bars,
        result=result,
        recommendation=recommendation,
        scanned_url=url
    )


# ---------------- DEMO TESTS ----------------

@app.route("/demo/<level>", methods=["POST"])
def demo(level):

    demo_urls = {
        "low": "https://www.wikipedia.org",
        "medium": "http://example.com/login/verify",
        "high": "http://192.0.2.10/login/verify",
        "invalid": "https://"
    }

    url = demo_urls.get(level)

    if url is None:
        return redirect(url_for("home"))

    result = analyze_url(url)

    save_scan(url, result)

    recommendation = get_recommendation(result["risk"])

    (
        total,
        low,
        medium,
        high,
        invalid,
        history,
        counts,
        bars
    ) = get_dashboard_data()

    return render_template_string(
        HTML,
        total=total,
        low=low,
        medium=medium,
        high=high,
        invalid=invalid,
        history=history,
        counts=counts,
        bars=bars,
        result=result,
        recommendation=recommendation,
        scanned_url=url
    )


# ---------------- CSV EXPORT ----------------

@app.route("/export")
def export():

    conn = get_connection()

    rows = conn.execute("""
        SELECT url, risk, score, reasons, scan_time
        FROM scans
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "URL",
        "Risk Level",
        "Risk Score",
        "Analysis Details",
        "Scan Date & Time (IST)"
    ])

    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=PhishGuard_Report.csv"
        }
    )


# ---------------- CLEAR HISTORY ----------------

@app.route("/clear", methods=["POST"])
def clear():

    conn = get_connection()

    conn.execute("DELETE FROM scans")

    conn.commit()
    conn.close()

    return redirect(url_for("home"))


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":

    print("PhishGuard is starting...")
    print("Open http://127.0.0.1:5000 in your browser")

    app.run(debug=True)