"""Exemplo de código Python/Flask seguindo boas práticas de segurança.

Inclui propositalmente uma string de rótulo de interface (`password_label`) para
demonstrar como uma regra regex determinística pode gerar um falso positivo que o
agente de IA do CodeGuard consegue filtrar analisando o contexto.
"""

import os
import sqlite3
from functools import wraps

import requests
from flask import Flask, abort, jsonify, render_template
from pydantic import BaseModel
from werkzeug.security import check_password_hash

app = Flask(__name__)

# Segredo carregado de variável de ambiente (não hardcoded)
API_KEY = os.getenv("CODEGUARD_DEMO_API_KEY", "")
API_ENDPOINT = "https://api.exemplo-seguro.com/v1/health"

# Falso positivo proposital para demonstração acadêmica:
# Trata-se apenas de um rótulo de interface (UI), não de uma credencial real.
password_label = "Digite sua senha para acessar o portal"


class UserLookupSchema(BaseModel):
    user_id: int


def login_required(view_fn):
    @wraps(view_fn)
    def wrapped(*args, **kwargs):
        if not os.getenv("DEMO_SESSION_ACTIVE"):
            abort(401)
        return view_fn(*args, **kwargs)

    return wrapped


def verify_user_credentials(stored_hash: str, provided_secret: str) -> bool:
    return check_password_hash(stored_hash, provided_secret)


@app.route("/admin/users/<int:user_id>")
@login_required
def get_user_safely(user_id: int):
    validated = UserLookupSchema.model_validate({"user_id": user_id})
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username FROM users WHERE id = ?",
        (validated.user_id,),
    )
    row = cursor.fetchone()
    conn.close()
    return jsonify({"label": password_label, "user": row})


@app.route("/status")
def check_upstream_status():
    response = requests.get(API_ENDPOINT, timeout=5)
    return render_template("status.html", status_code=response.status_code)
