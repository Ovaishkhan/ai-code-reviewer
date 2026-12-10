# Intentionally vulnerable sample code for demos and tests. Do NOT use in real projects.
import hashlib
import os
import sqlite3
import subprocess

DB_PASSWORD = "SuperSecret123"


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % user_id)  # SQL injection
    return cursor.fetchone()


def find_by_name(name):
    conn = sqlite3.connect("app.db")
    query = f"SELECT * FROM users WHERE name = '{name}'"  # SQL injection
    return conn.execute(query).fetchall()


def ping(host):
    os.system("ping -c 1 " + host)  # command injection


def run(cmd):
    return subprocess.call(cmd, shell=True)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # weak hash


def calculate(expression):
    return eval(expression)  # code injection


def average(numbers):
    total = 0
    for n in numbers:
        total += n
    return total / len(numbers)  # crashes on an empty list
