import pymysql
from pymysql.cursors import DictCursor
from config import DB_CONFIG


def get_connection():
    return pymysql.connect(
        **DB_CONFIG,
        cursorclass=DictCursor
    )
