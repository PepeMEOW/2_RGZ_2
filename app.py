import os
import string
import secrets
from datetime import datetime

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session, g
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from db import db_connect, db_close


app = Flask(__name__)

app.secret_key = os.environ['SECRET_KEY']

@app.before_request         #Декоратор @app.before_request позволяет выполнить функцию перед обработкой каждого входящего запроса.
def load_user():

    g.is_admin = False

    if 'user_id' not in session:
        return

    if request.endpoint == 'static':
        return

    conn, cur = db_connect()
                                #получение админки
    try:
        cur.execute("""
            SELECT is_admin
            FROM users
            WHERE id = %s;
        """, (session['user_id'],))

        user = cur.fetchone()

    finally:
        db_close(conn, cur)

    if user is None:
        session.clear()
        return

    g.is_admin = user['is_admin']

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)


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
                                                                #инфа о местах(id брони)
        cur.execute("""
            SELECT
                bookings.id AS booking_id,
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


@app.route(         #выбираем сеанс с которым нужно работать 
    '/session/<int:session_id>/seat/<int:seat_number>',
    methods=['POST']
)
def manage_seat(session_id, seat_number):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not session.get('csrf_token') or (
        request.form.get('csrf_token') != session['csrf_token']
    ):
        return 'Некорректный запрос', 400

    if seat_number < 1 or seat_number > 30:
        return 'Некорректный номер места', 400

    action = request.form.get('action')

    if action not in ('book', 'cancel'):
        return 'Неизвестное действие', 400

    user_id = session['user_id']        #id при авторизации

    conn, cur = db_connect()

    try:
        cur.execute("""
            SELECT id
            FROM users
            WHERE id = %s
            FOR UPDATE;
        """, (user_id,))

        if cur.fetchone() is None:
            session.clear()
            return redirect(url_for('login'))

        cur.execute("""
            SELECT
                id,
                date + time <=
                    (clock_timestamp() AT TIME ZONE 'Asia/Novosibirsk')
                    AS is_past
            FROM sessions
            WHERE id = %s
            FOR SHARE;
        """, (session_id,))

        cinema_session = cur.fetchone()  

        if cinema_session is None:
            flash('Сеанс не найден', 'error')
            return redirect(url_for('index'))

        if cinema_session['is_past']:           #проверка времени начала сеанса
            flash('Нельзя изменить прошедший сеанс', 'error')

            return redirect(url_for(
                'show_session',
                session_id=session_id
            ))

        if action == 'book':

            cur.execute("""
                SELECT COUNT(*) AS count
                FROM bookings
                WHERE user_id = %s AND session_id = %s;
            """, (user_id, session_id))

            count = cur.fetchone()['count']

            if count >= 5:
                flash(
                    'Можно забронировать не более 5 мест',
                    'error'
                )

                return redirect(url_for(
                    'show_session',
                    session_id=session_id
                ))
                                                            #подсчет броней
            cur.execute("""
                INSERT INTO bookings (
                    user_id, session_id, seat_number
                )
                VALUES (%s, %s, %s)
                ON CONFLICT (session_id, seat_number)
                DO NOTHING
                RETURNING id;
            """, (user_id, session_id, seat_number))

            booking = cur.fetchone()

            if booking is None:
                flash('Это место уже занято', 'error')
            else:
                flash(
                    f'Место № {seat_number} забронировано',
                    'success'
                )

        elif action == 'cancel':
                                            #добавление броней в БД
            cur.execute("""
                DELETE FROM bookings
                WHERE user_id = %s
                    AND session_id = %s
                    AND seat_number = %s
                RETURNING id;
            """, (user_id, session_id, seat_number))

            booking = cur.fetchone()

            if booking is None:
                flash(
                    'У вас нет брони на это место',
                    'error'
                )
            else:
                flash(
                    f'Бронирование места № {seat_number} отменено',
                    'success'
                )

        conn.commit()

    finally:
        db_close(conn, cur)

    return redirect(url_for(
        'show_session',
        session_id=session_id
    ))


@app.route('/admin', methods=['GET', 'POST'])
def admin():

    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not g.is_admin:
        flash('Недостаточно прав для доступа', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':

        if request.form.get('csrf_token') != session['csrf_token']:
            return 'Некорректный запрос', 400

        movie = request.form.get('movie', '').strip()
        date = request.form.get('date', '')
        time = request.form.get('time', '')

        if not movie or not date or not time:
            flash('Заполните все поля', 'error')
            return redirect(url_for('admin'))

        if len(movie) > 150:
            flash('Название фильма слишком длинное', 'error')
            return redirect(url_for('admin'))

        try:
            session_datetime = datetime.strptime(
                f'{date} {time}',
                '%Y-%m-%d %H:%M'
            )

        except ValueError:
            flash('Некорректная дата или время', 'error')
            return redirect(url_for('admin'))

        conn, cur = db_connect()

        try:
            cur.execute("""
                INSERT INTO sessions (movie, date, time)
                SELECT %s, %s, %s
                WHERE %s >
                    (clock_timestamp() AT TIME ZONE 'Asia/Novosibirsk')
                RETURNING id;
            """, (
                movie,
                session_datetime.date(),
                session_datetime.time(),
                session_datetime
            ))

            new_session = cur.fetchone()

            if new_session is None:
                flash(
                    'Нельзя создать сеанс в прошлом',
                    'error'
                )
            else:
                conn.commit()
                flash('Сеанс успешно добавлен', 'success')

        finally:
            db_close(conn, cur)

        return redirect(url_for('admin'))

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
        'admin.html',
        sessions=sessions
    )


@app.route('/admin/delete_session/<int:session_id>', methods=['POST'])
def delete_session(session_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not g.is_admin:
        flash('Недостаточно прав для удаления сеанса', 'error')
        return redirect(url_for('index'))

    if not session.get('csrf_token') or (
        request.form.get('csrf_token') != session['csrf_token']
    ):
        return 'Некорректный запрос', 400

    conn, cur = db_connect()

    try:
        cur.execute("""
            DELETE FROM sessions
            WHERE id = %s
              AND date + time >
                  (clock_timestamp() AT TIME ZONE 'Asia/Novosibirsk')
            RETURNING id;
        """, (session_id,))

        deleted_session = cur.fetchone()

        if deleted_session is None:
            flash(
                'Сеанс не найден или уже прошёл',
                'error'
            )
        else:
            conn.commit()

            flash(
                'Сеанс успешно удалён',
                'success'
            )

    finally:
        db_close(conn, cur)

    return redirect(url_for('admin'))


@app.route(
    '/admin/cancel_booking/<int:session_id>/<int:booking_id>',
    methods=['POST']
)
def admin_cancel_booking(session_id, booking_id):

    if 'user_id' not in session:
        return redirect(url_for('login'))

    if not g.is_admin:
        flash('Недостаточно прав для снятия брони', 'error')
        return redirect(url_for('index'))

    if not session.get('csrf_token') or (
        request.form.get('csrf_token') != session['csrf_token']
    ):
        return 'Некорректный запрос', 400

    conn, cur = db_connect()

    try:                                #удаление брони  #using - сверяет данные с дргуими таблицами
        cur.execute("""                     
            DELETE FROM bookings
            USING sessions
            WHERE bookings.id = %s
              AND bookings.session_id = %s
              AND bookings.session_id = sessions.id
              AND sessions.date + sessions.time >
                  (clock_timestamp() AT TIME ZONE 'Asia/Novosibirsk')
            RETURNING bookings.seat_number;
        """, (booking_id, session_id))

        booking = cur.fetchone()

        if booking is None:
            flash(
                'Бронирование не найдено или сеанс уже прошёл',
                'error'
            )

        else:
            conn.commit()

            flash(
                f"Бронь места № {booking['seat_number']} снята",
                'success'
            )

    finally:
        db_close(conn, cur)

    return redirect(url_for(
        'show_session',
        session_id=session_id
    ))


if __name__ == '__main__':
    app.run(debug=True)