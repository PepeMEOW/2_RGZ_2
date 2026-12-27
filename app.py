import os
import string

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from db import db_connect, db_close


app = Flask(__name__)

app.secret_key = os.environ['SECRET_KEY']


@app.route('/')
def index():

    if 'user_id' not in session:
        return render_template('index.html')

    conn, cur = db_connect()

    try:
        cur.execute("""
            SELECT
                id,
                movie,
                date,
                time,
                date + time <=
                    (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Novosibirsk')
                    AS is_past
            FROM sessions
            ORDER BY is_past, date, time;
        """)

        sessions = cur.fetchall()

    finally:
        db_close(conn, cur)

    return render_template(
        'index.html',
        sessions=sessions
    )


@app.route('/register', methods=['GET', 'POST'])
def register():
    
    if 'user_id' in session:
        return redirect(url_for('index'))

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


@app.route('/login', methods=['GET', 'POST'])
def login():

    if 'user_id' in session:
        return redirect(url_for('index'))

    if request.method == 'GET':
        return render_template('login.html')

    login = request.form.get('login', '')
    password = request.form.get('password', '')

    if not login or not password:
        return render_template(
            'login.html',
            error='Заполните все поля'
        )

    allowed_chars = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    if len(login) > 50 or not all(
        char in allowed_chars for char in login + password
    ):
        return render_template(
            'login.html',
            error='Недопустимые символы или длина логина'
        )

    conn, cur = db_connect()

    try:
        cur.execute("""
            SELECT id, name, login, password
            FROM users
            WHERE login = %s;
        """, (login,))

        user = cur.fetchone()

    finally:
        db_close(conn, cur)

    if user is None or not check_password_hash(
        user['password'], password
    ):
        return render_template(
            'login.html',
            error='Неверный логин или пароль'
        )

    session.clear()

    session['user_id'] = user['id']         #сохранение сессии
    session['name'] = user['name']
    session['login'] = user['login']
 
    flash('Вы успешно вошли в аккаунт!')

    return redirect(url_for('index'))


@app.route('/logout', methods=['POST'])
def logout():

    session.clear()

    flash('Вы вышли из аккаунта')

    return redirect(url_for('index'))


@app.route('/delete_account', methods=['GET', 'POST'])
def delete_account():

    if 'user_id' not in session:
        return redirect(url_for('login'))    #перенаправление если не авторизован

    if request.method == 'GET':
        return render_template('delete_account.html')

    password = request.form.get('password', '')

    if not password:
        return render_template(
            'delete_account.html',
            error='Введите пароль'
        )

    conn, cur = db_connect()
                                                #получение пороля из БД

    try:
        cur.execute("""                                               SELECT password
            FROM users
            WHERE id = %s;
        """, (session['user_id'],))

        user = cur.fetchone()

        if user is None:
            session.clear()
            return redirect(url_for('login'))

        if not check_password_hash(user['password'], password):
            return render_template(
                'delete_account.html',
                error='Неверный пароль'
            )

        cur.execute("""
            DELETE FROM users
            WHERE id = %s;
        """, (session['user_id'],))

        conn.commit()

    finally:
        db_close(conn, cur)

    session.clear()

    flash('Ваш аккаунт успешно удалён')

    return redirect(url_for('index'))

@app.route('/session/<int:session_id>')   #здесь создаем маршрут с измененным параметром
def show_session(session_id):             #чтобы с помощью id сессии перекидывать на страницу с сеансом

    if 'user_id' not in session:
        return redirect(url_for('login'))

    conn, cur = db_connect()

    try:                            #Инфа о конкретном сеансе
        cur.execute("""
            SELECT
                id,
                movie,
                date,
                time,
                date + time <=
                    (CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Novosibirsk')
                    AS is_past
            FROM sessions
            WHERE id = %s;
        """, (session_id,))

        cinema_session = cur.fetchone()

        if cinema_session is None:
            flash('Сеанс не найден')
            return redirect(url_for('index'))
                                                                #инфа о местах
        cur.execute("""
            SELECT
                bookings.seat_number,
                bookings.user_id,
                users.name
            FROM bookings
            JOIN users ON bookings.user_id = users.id
            WHERE bookings.session_id = %s;
        """, (session_id,))

        bookings = cur.fetchall()

    finally:
        db_close(conn, cur)

    seats = {}

    for booking in bookings:
        seats[booking['seat_number']] = booking

    return render_template(
        'session.html',
        cinema_session=cinema_session,
        seats=seats
    )



if __name__ == '__main__':
    app.run(debug=True)