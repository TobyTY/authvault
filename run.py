"""Start the server: python run.py (needs AUTHVAULT_JWT_SECRET and AUTHVAULT_ENC_KEY)."""
import uvicorn

from app.main import create_app, settings_from_env

if __name__ == "__main__":
    uvicorn.run(create_app(settings_from_env()), host="127.0.0.1", port=8000)
