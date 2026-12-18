"""
Production WSGI entrypoint for Gunicorn (Render / Railway / Linux cloud hosts).
"""

from app import create_app

app = create_app()
