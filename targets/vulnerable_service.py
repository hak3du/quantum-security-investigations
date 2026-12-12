"""Intentionally vulnerable training target; never deploy this file."""
import pickle
from flask import render_template_string

def decode_payload(payload: bytes):
    return pickle.loads(payload)

def greet(name: str):
    return render_template_string("Hello " + name)
