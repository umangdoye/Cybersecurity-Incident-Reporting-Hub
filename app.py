from flask import Flask, render_template, request, redirect, url_for
from pymongo import MongoClient
from datetime import datetime
from bson.objectid import ObjectId
from sklearn.tree import DecisionTreeClassifier
import numpy as np

app = Flask(__name__)

# ==========================
# 🔗 MongoDB Connection
# ==========================
client = MongoClient("mongodb://localhost:27017/")
db = client["cyberhub"]
collection = db["incidents"]

# ==========================
# 🤖 AI MODEL (Decision Tree)
# ==========================
X = np.array([[1], [2], [3], [4], [5], [6], [7], [8], [9]])
y = np.array(["Low", "Low", "Low",
              "Medium", "Medium", "Medium",
              "High", "High", "High"])

model = DecisionTreeClassifier()
model.fit(X, y)
# 🤖 AI Attack Detection


def detect_attack(description):
    text = description.lower()

    if "email" in text or "link" in text or "otp" in text:
        return "Phishing"

    elif "encrypted" in text or "locked" in text or "ransom" in text:
        return "Ransomware"

    elif "traffic" in text or "server down" in text or "flood" in text:
        return "DDoS"

    else:
        return "Phishing"

# ==========================
# 🏠 HOME PAGE
# ==========================


@app.route('/')
def home():
    return render_template("index.html")


# ==========================
# ➕ ADD INCIDENT
# ==========================
@app.route('/report', methods=['POST'])
def report():

    impact = int(request.form['impact'])

    # 🤖 AI Prediction for severity
    severity = model.predict([[impact]])[0]

    desc = request.form['desc']
    attack_type = detect_attack(desc)

    data = {
        "organization": request.form['org'],
        "attack_type": attack_type,
        "impact": impact,
        "severity": severity,
        "description": desc,
        "timestamp": datetime.now(),
        "incident_id": str(datetime.now().timestamp())
    }

    collection.insert_one(data)
    return redirect('/view')


# ==========================
# 📊 VIEW DASHBOARD
# ==========================
@app.route('/view')
def view():

    # 🔍 Filters
    search = request.args.get('search')
    type_filter = request.args.get('type')

    query = {}

    if search:
        query["organization"] = {"$regex": search, "$options": "i"}

    if type_filter:
        query["attack_type"] = type_filter

    # 📊 Fetch data
    data = list(collection.find(query))

    # 🔽 Sort by impact
    data = sorted(data, key=lambda x: x.get('impact', 0), reverse=True)

    # 📊 Dashboard counts
    total = len(data)
    high = len([i for i in data if i.get('severity') == 'High'])
    medium = len([i for i in data if i.get('severity') == 'Medium'])
    low = len([i for i in data if i.get('severity') == 'Low'])

    # 📊 Attack counts
    phishing = len([i for i in data if i.get('attack_type') == 'Phishing'])
    ransomware = len([i for i in data if i.get('attack_type') == 'Ransomware'])
    ddos = len([i for i in data if i.get('attack_type') == 'DDoS'])

    # ==========================
    # 🤖 AI PREDICTION (Average Impact)
    # ==========================
    avg_impact = sum([i.get('impact', 0)
                     for i in data]) / len(data) if data else 0
    prediction = model.predict([[avg_impact]])[0]

    # ==========================
    # 🛡️ AI SUGGESTIONS
    # ==========================
    if prediction == "High":
        suggestion = [
            "Enable firewall and intrusion detection systems",
            "Update all software and security patches",
            "Conduct regular security audits",
            "Use multi-factor authentication (MFA)",
            "Monitor network traffic continuously"
        ]

    elif prediction == "Medium":
        suggestion = [
            "Train employees against phishing attacks",
            "Use strong passwords",
            "Backup important data regularly",
            "Install antivirus software"
        ]

    else:
        suggestion = [
            "Maintain current security practices",
            "Monitor system occasionally",
            "Keep software updated"
        ]

    return render_template("report.html",
                           incidents=data,
                           total=total,
                           high=high,
                           medium=medium,
                           low=low,
                           phishing=phishing,
                           ransomware=ransomware,
                           ddos=ddos,
                           prediction=prediction,
                           suggestion=suggestion)


# ==========================
# 🗑️ DELETE INCIDENT
# ==========================
@app.route('/delete/<id>')
def delete(id):
    collection.delete_one({"_id": ObjectId(id)})
    return redirect(url_for('view'))


# ==========================
# ✏️ EDIT INCIDENT
# ==========================
@app.route('/edit/<id>', methods=['GET', 'POST'])
def edit(id):

    if request.method == 'POST':
        collection.update_one(
            {"_id": ObjectId(id)},
            {"$set": {
                "organization": request.form['org'],
                "attack_type": request.form['type'],
                "description": request.form['desc']
            }}
        )
        return redirect('/view')

    incident = collection.find_one({"_id": ObjectId(id)})
    return render_template("edit.html", i=incident)


# ==========================
# ▶️ RUN SERVER
# ==========================
if __name__ == "__main__":
    app.run(debug=True)
