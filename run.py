"""Start the remediated-by-default local application."""
import os
from app import app

if __name__ == "__main__":
    app.run(host=os.environ.get("LAB_BIND_HOST", "127.0.0.1"), port=5000, debug=False)
