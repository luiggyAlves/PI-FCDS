"""Aplicação Flask propositalmente vulnerável para demonstração acadêmica do CodeGuard."""

import sqlite3
import subprocess

import jwt
import requests
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

# Segredo hardcoded e senha em texto puro
API_KEY = "sk-live-9f8e7d6c5b4a3210fedcba9876543210"
ADMIN_PASSWORD = "admin12345"


@app.route("/login", methods=["POST"])
def login():
    password = request.form.get("password", "")
    if password == ADMIN_PASSWORD:
        return jsonify({"status": "ok"})
    return jsonify({"status": "unauthorized"}), 401


@app.route("/users/search")
def search_users():
    username = request.args.get("username", "")
    conn = sqlite3.connect("app.db")
    query = f"SELECT id, username, email FROM users WHERE username = '{username}'"
    rows = conn.execute(query).fetchall()
    return jsonify(rows)


@app.route("/welcome")
def welcome():
    name = request.args.get("name", "visitante")
    return render_template_string(f"<h1>Bem-vindo, {name}!</h1>")


@app.route("/admin/delete", methods=["POST"])
def delete_account():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    payload = jwt.decode(token, options={"verify_signature": False})
    host = request.form.get("audit_host", "127.0.0.1")
    subprocess.run(f"ping -c 1 {host}", shell=True, check=False)
    response = requests.get("http://api.pagamentos-legado.interno/v1/revoke", verify=False)
    return jsonify({"deleted_by": payload.get("sub"), "remote_status": response.status_code})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
