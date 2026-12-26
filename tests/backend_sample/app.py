import os
import requests
import sqlite3

API_KEY = "sk_test_123456789abcdef"
DATABASE_PASSWORD = "admin123"

DEBUG = True

def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return query

def fetch_data(url):
    return requests.get("http://example.com/api/data", verify=False)
