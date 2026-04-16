from fastapi import FastAPI, Cookie, Request, Response, HTTPException, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Annotated, Optional
from datetime import datetime
import uuid
import time
import hmac
import hashlib

from models import UserCreate, sample_products

app = FastAPI()

fake_users = {
    "user123": "password123",
    "alice": "qwerty"
}

sessions = {}
SECRET_KEY = "my_secret_key_123"


# 3.1
@app.post("/create_user")
def create_user(user: UserCreate):
    if user.age is not None and user.age <= 0:
        raise HTTPException(status_code=400, detail="age must be positive")
    return user


# 3.2
@app.get("/products/search")
def search_products(keyword: str, category: Optional[str] = None, limit: int = 10):
    result = []
    for p in sample_products:
        if keyword.lower() in p["name"].lower():
            if category is None or p["category"].lower() == category.lower():
                result.append(p)
    return result[:limit]


@app.get("/product/{product_id}")
def get_product(product_id: int):
    for p in sample_products:
        if p["product_id"] == product_id:
            return p
    raise HTTPException(status_code=404, detail="Product not found")


# 5.1
@app.post("/login")
def login(data: dict, response: Response):
    username = data.get("username")
    password = data.get("password")

    if username not in fake_users or fake_users[username] != password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = str(uuid.uuid4())
    sessions[token] = username

    response.set_cookie(key="session_token", value=token, httponly=True)
    return {"message": "Logged in"}


@app.get("/user")
def get_user(session_token: Optional[str] = Cookie(default=None)):
    if session_token is None or session_token not in sessions:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})
    username = sessions[session_token]
    return {"username": username, "email": f"{username}@example.com"}


# 5.2
def sign(value: str):
    return hmac.new(SECRET_KEY.encode(), value.encode(), hashlib.sha256).hexdigest()

def make_token(user_id: str):
    return f"{user_id}.{sign(user_id)}"

def verify_token(token: str):
    parts = token.split(".")
    if len(parts) != 2:
        return None
    user_id, signature = parts
    if sign(user_id) != signature:
        return None
    return user_id


@app.post("/login_signed")
def login_signed(data: dict, response: Response):
    username = data.get("username")
    password = data.get("password")

    if username not in fake_users or fake_users[username] != password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = make_token(str(uuid.uuid4()))
    response.set_cookie(key="session_token", value=token, httponly=True, max_age=3600)
    return {"message": "Logged in"}


@app.get("/profile")
def get_profile(session_token: Optional[str] = Cookie(default=None)):
    if session_token is None:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})
    user_id = verify_token(session_token)
    if user_id is None:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})
    return {"user_id": user_id, "email": "user@example.com"}


# 5.3
def make_advanced_token(user_id: str, ts: int):
    payload = f"{user_id}.{ts}"
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

def verify_advanced_token(token: str):
    parts = token.split(".")
    if len(parts) != 3:
        return None, None
    user_id, ts_str, sig = parts
    payload = f"{user_id}.{ts_str}"
    if hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest() != sig:
        return None, None
    return user_id, int(ts_str)


@app.post("/login_advanced")
def login_advanced(data: dict, response: Response):
    username = data.get("username")
    password = data.get("password")

    if username not in fake_users or fake_users[username] != password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = make_advanced_token(str(uuid.uuid4()), int(time.time()))
    response.set_cookie(key="session_token", value=token, httponly=True, secure=False, max_age=300)
    return {"message": "Logged in"}


@app.get("/profile_advanced")
def get_profile_advanced(session_token: Optional[str] = Cookie(default=None), response: Response = None):
    if session_token is None:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})

    user_id, last_active = verify_advanced_token(session_token)
    if user_id is None:
        return JSONResponse(status_code=401, content={"message": "Invalid session"})

    elapsed = int(time.time()) - last_active

    if elapsed >= 300:
        return JSONResponse(status_code=401, content={"message": "Session expired"})

    if elapsed >= 180:
        new_token = make_advanced_token(user_id, int(time.time()))
        response.set_cookie(key="session_token", value=new_token, httponly=True, secure=False, max_age=300)

    return {"user_id": user_id, "email": "user@example.com"}


# 5.5
class CommonHeaders(BaseModel):
    user_agent: str
    accept_language: str


# 5.4
@app.get("/headers")
def get_headers(headers: Annotated[CommonHeaders, Header()]):
    return {"User-Agent": headers.user_agent, "Accept-Language": headers.accept_language}


@app.get("/info")
def get_info(headers: Annotated[CommonHeaders, Header()], response: Response):
    response.headers["X-Server-Time"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {"User-Agent": headers.user_agent, "Accept-Language": headers.accept_language}
    }
