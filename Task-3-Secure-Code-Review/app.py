from flask import (
    
    Flask, request, redirect, url_for,
    session, send_file, render_template_string
)

from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

from pathlib import Path
import sqlite3
import os
import secrets
import time


app = Flask(__name__)

# Secret key
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    secrets.token_hex(32)
)

DATABASE = "secure_files.db"

UPLOAD_FOLDER = Path("secure_files")
UPLOAD_FOLDER.mkdir(exist_ok=True)


# ---------------- ENCRYPTION ----------------

KEY_FILE = Path("encryption.key")

if not KEY_FILE.exists():
    KEY_FILE.write_bytes(Fernet.generate_key())

fernet = Fernet(KEY_FILE.read_bytes())


# ---------------- DATABASE ----------------

def get_db():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def create_database():

    db = get_db()

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            password TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'user'

        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS files (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            filename TEXT NOT NULL,

            stored_name TEXT NOT NULL,

            owner_id INTEGER NOT NULL,

            created_at INTEGER NOT NULL

        )
    """)

    db.commit()

    db.close()


# ---------------- HTML TEMPLATE ----------------

PAGE = """

<!DOCTYPE html>

<html>

<head>

<title>Secure File Sharing</title>

<style>

* {
    box-sizing: border-box;
}

body {

    margin: 0;

    font-family: Arial, sans-serif;

    background: #08111f;

    color: white;

}

.container {

    width: 90%;

    max-width: 900px;

    margin: 60px auto;

}

.card {

    background: #111f33;

    padding: 30px;

    border-radius: 18px;

    margin-bottom: 25px;

}

h1 {

    color: #55c8ff;

}

h2 {

    color: #7be0ff;

}

input {

    width: 100%;

    padding: 14px;

    margin: 8px 0;

    border-radius: 8px;

    border: none;

}

button {

    width: 100%;

    padding: 14px;

    margin-top: 10px;

    background: #1597d3;

    color: white;

    border: none;

    border-radius: 8px;

    cursor: pointer;

    font-weight: bold;

}

button:hover {

    background: #20b0ee;

}

a {

    color: #62d5ff;

}

.file {

    background: #192c44;

    padding: 15px;

    margin: 10px 0;

    border-radius: 10px;

}

.error {

    color: #ff7777;

}

.success {

    color: #6df0a3;

}

</style>

</head>


<body>

<div class="container">

{{ content | safe }}

</div>

</body>

</html>

"""


# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])

def register():

    message = ""

    if request.method == "POST":

        username = request.form["username"].strip()

        password = request.form["password"]

        confirm_password = request.form["confirm_password"]


        # Basic validation

        if len(username) < 3:

            message = "Username must contain at least 3 characters."

        elif len(password) < 8:

            message = "Password must contain at least 8 characters."

        elif password != confirm_password:

            message = "Passwords do not match."

        else:

            db = get_db()

            try:

                # Hash the password

                hashed_password = generate_password_hash(password)


                # Parameterized query

                db.execute("""

                    INSERT INTO users
                    (username, password, role)

                    VALUES (?, ?, ?)

                """, (

                    username,
                    hashed_password,
                    "user"

                ))

                db.commit()

                db.close()


                return redirect(url_for("login"))


            except sqlite3.IntegrityError:

                db.close()

                message = "Username already exists."


    content = f"""

    <div class="card">

        <h1>📝 Create Account</h1>

        <p class="error">{message}</p>


        <form method="POST">

            <input
                type="text"
                name="username"
                placeholder="Choose a username"
                required
            >


            <input
                type="password"
                name="password"
                placeholder="Choose a password"
                required
            >


            <input
                type="password"
                name="confirm_password"
                placeholder="Confirm password"
                required
            >


            <button type="submit">

                Create Account

            </button>

        </form>


        <br>

        <a href="/">

            Already have an account? Login

        </a>

    </div>

    """

    return render_template_string(

        PAGE,

        content=content

    )


# ---------------- LOGIN ----------------

@app.route("/", methods=["GET", "POST"])

def login():

    if "user_id" in session:

        return redirect(url_for("dashboard"))


    message = ""


    if request.method == "POST":

        username = request.form["username"]

        password = request.form["password"]


        db = get_db()


        # Parameterized SQL query

        user = db.execute("""

            SELECT *

            FROM users

            WHERE username = ?

        """, (username,)).fetchone()


        db.close()


        if user and check_password_hash(

            user["password"],

            password

        ):

            session["user_id"] = user["id"]

            session["username"] = user["username"]

            session["role"] = user["role"]


            return redirect(url_for("dashboard"))


        message = "Invalid username or password."


    content = f"""

    <div class="card">

        <h1>🔐 Secure File Sharing</h1>

        <h2>Login</h2>

        <p class="error">{message}</p>


        <form method="POST">

            <input

                type="text"

                name="username"

                placeholder="Username"

                required

            >


            <input

                type="password"

                name="password"

                placeholder="Password"

                required

            >


            <button type="submit">

                Login

            </button>

        </form>


        <br>

        <a href="/register">

            Create a new account

        </a>

    </div>

    """


    return render_template_string(

        PAGE,

        content=content

    )


# ---------------- DASHBOARD ----------------

@app.route("/dashboard")

def dashboard():

    if "user_id" not in session:

        return redirect(url_for("login"))


    db = get_db()


    files = db.execute("""

        SELECT *

        FROM files

        WHERE owner_id = ?

        ORDER BY created_at DESC

    """, (

        session["user_id"],

    )).fetchall()


    db.close()


    file_html = ""


    for file in files:

        file_html += f"""

        <div class="file">

            📄 <b>{file["filename"]}</b>

            <br><br>

            <a href="/download/{file["id"]}">

                Download

            </a>

        </div>

        """


    content = f"""

    <div class="card">

        <h1>🔐 Secure File Sharing</h1>

        <p>

            Welcome,

            <b>{session["username"]}</b>

        </p>

        <p>

            Role: <b>{session["role"]}</b>

        </p>


        <a href="/logout">

            Logout

        </a>

    </div>


    <div class="card">

        <h2>📤 Upload File</h2>


        <form

            method="POST"

            action="/upload"

            enctype="multipart/form-data"

        >

            <input

                type="file"

                name="file"

                required

            >


            <button type="submit">

                🔒 Encrypt & Upload

            </button>

        </form>

    </div>


    <div class="card">

        <h2>📁 Your Files</h2>


        {

            file_html

            if file_html

            else

            "<p>No files uploaded yet.</p>"

        }

    </div>

    """


    return render_template_string(

        PAGE,

        content=content

    )


# ---------------- UPLOAD ----------------

@app.route("/upload", methods=["POST"])

def upload():

    if "user_id" not in session:

        return redirect(url_for("login"))


    file = request.files.get("file")


    if not file or file.filename == "":

        return "No file selected."


    # Prevent path traversal

    original_name = Path(file.filename).name


    data = file.read()


    # Encrypt file

    encrypted_data = fernet.encrypt(data)


    # Random storage filename

    stored_name = secrets.token_hex(32)


    file_path = UPLOAD_FOLDER / stored_name


    file_path.write_bytes(encrypted_data)


    db = get_db()


    db.execute("""

        INSERT INTO files

        (filename, stored_name, owner_id, created_at)

        VALUES (?, ?, ?, ?)

    """, (

        original_name,

        stored_name,

        session["user_id"],

        int(time.time())

    ))


    db.commit()

    db.close()


    return redirect(url_for("dashboard"))


# ---------------- DOWNLOAD ----------------

@app.route("/download/<int:file_id>")

def download(file_id):

    if "user_id" not in session:

        return redirect(url_for("login"))


    db = get_db()


    file = db.execute("""

        SELECT *

        FROM files

        WHERE id = ?

    """, (file_id,)).fetchone()


    db.close()


    if not file:

        return "File not found.", 404


    # Access control

    if file["owner_id"] != session["user_id"]:

        return "Access denied.", 403


    file_path = UPLOAD_FOLDER / file["stored_name"]


    if not file_path.exists():

        return "File not found.", 404


    encrypted_data = file_path.read_bytes()


    try:

        decrypted_data = fernet.decrypt(

            encrypted_data

        )

    except Exception:

        return "Unable to decrypt file.", 500


    temp_file = (

        UPLOAD_FOLDER /

        ("temp_" + secrets.token_hex(16))

    )


    temp_file.write_bytes(decrypted_data)


    response = send_file(

        temp_file,

        as_attachment=True,

        download_name=file["filename"]

    )


    @response.call_on_close

    def delete_temp_file():

        try:

            temp_file.unlink()

        except FileNotFoundError:

            pass


    return response


# ---------------- LOGOUT ----------------

@app.route("/logout")

def logout():

    session.clear()

    return redirect(url_for("login"))


# ---------------- START ----------------

if __name__ == "__main__":

    create_database()

    print("----------------------------------")

    print("Secure File Sharing Application")

    print("----------------------------------")

    print("Open: http://127.0.0.1:5000")

    print("----------------------------------")


    app.run(debug=True)