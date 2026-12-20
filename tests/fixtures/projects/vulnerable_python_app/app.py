"""App PROPOSITALMENTE vulnerável, usado apenas como fixture de testes do Athos.
Os valores abaixo são falsos e não dão acesso a nada."""
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

payment_api_key = "Zx9fQ2LmT7pW4kR8vN3bY6cJ1hD5sA0eG"  # segredo FALSO para teste


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/user")
def user():
    conn = sqlite3.connect("app.db")
    name = request.args.get("name", "")
    return str(conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))
