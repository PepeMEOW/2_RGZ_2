import os
import psycopg2
import psycopg2.extras
from dotenv import load_dotenv


load_dotenv()


def db_connect():
    conn = psycopg2.connect(
        host=os.getenv('DB_HOST'),
        port=os.getenv('DB_PORT'),
        database=os.getenv('DB_NAME'),
        user=os.getenv('DB_USER'),
        password=os.getenv('DB_PASSWORD')
    )

    cur = conn.cursor(
        cursor_factory=psycopg2.extras.RealDictCursor
    )

    return conn, cur


def db_close(conn, cur):
    cur.close()
    conn.close()



