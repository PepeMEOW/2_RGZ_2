import os
import string

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)

from werkzeug.security import generate_password_hash

from db import db_connect, db_close


app = Flask(__name__)

app.secret_key = os.environ['SECRET_KEY']


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'GET':
        return render_template('register.html')

    name = request.form.get('name', '').strip()      #strip -удаляет пробелы.
    login = request.form.get('login', '')            #Это данные который пользователь ввел в HTML форму
    password = request.form.get('password', '')

    if not name or not login or not password:
        return render_template(
            'register.html',
            error='Заполните все поля'
        )

    if len(name) > 100 or len(login) > 50:
        return render_template(
            'register.html',
            error='Превышена допустимая длина имени или логина'
        )

    if not any(char.isalpha() for char in name) or not all(
        char.isalpha() or char in " -'" for char in name
    ):
        return render_template(
            'register.html',
            error='Некорректное имя'
        )

    allowed_chars = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    if not all(char in allowed_chars for char in login):
        return render_template(
            'register.html',
            error='Логин может содержать только латинские буквы, цифры и знаки препинания'
        )

    if not all(char in allowed_chars for char in password):
        return render_template(
            'register.html',
            error='Пароль может содержать только латинские буквы, цифры и знаки препинания'
        )

    password_hash = generate_password_hash(password)   #Хеширование вместе с солью

    conn, cur = db_connect()

    try:
        cur.execute("""
            INSERT INTO users (name, login, password)
            VALUES (%s, %s, %s)
            ON CONFLICT (login) DO NOTHING
            RETURNING id;
        """, (name, login, password_hash))

        user = cur.fetchone()

        if user is None:
            return render_template(
                'register.html',
                error='Пользователь с таким логином уже существует'
            )

        conn.commit()

    finally:
        db_close(conn, cur)

    flash('Регистрация прошла успешно!')

    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(debug=True)