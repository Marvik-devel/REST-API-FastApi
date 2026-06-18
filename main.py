import time
import jwt
import bcrypt
import aiosqlite
from typing import Optional
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Query, Depends, Header

app = FastAPI(title="AdBoard API Pro")

DB_NAME = "fastapi_db.sqlite"
JWT_SECRET = "fastapi-secret-key-999"
JWT_ALGORITHM = "HS256"


# инициализация базы
@app.on_event("startup")
async def init_db():
    async with aiosqlite.connect(DB_NAME) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE,
                password_hash TEXT
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS ads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT,
                description TEXT,
                price REAL,
                created_at TEXT,
                owner_id INTEGER,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            )
        """)
        await db.commit()


#  функция проверки
async def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Unauthorized: No token provided")

    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload  # возвращаем инфу о юзере
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid or expired token")


# авторизация

@app.post("/register", status_code=201)
async def register(payload: dict):
    email = payload.get("email")
    password = payload.get("password")
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password required")

    salt = bcrypt.gensalt()
    pwd_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    async with aiosqlite.connect(DB_NAME) as db:
        try:
            await db.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, pwd_hash))
            await db.commit()
        except aiosqlite.IntegrityError:
            raise HTTPException(status_code=400, detail="Email already registered")

    return {"status": "registered"}


@app.post("/login")
async def login(payload: dict):
    email = payload.get("email")
    password = payload.get("password")

    async with aiosqlite.connect(DB_NAME) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM users WHERE email = ?", (email,)) as cursor:
            user = await cursor.fetchone()

    if not user or not bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
        raise HTTPException(status_code=401, detail="Bad credentials")

    token = jwt.encode({
        'user_id': user['id'],
        'email': user['email'],
        'exp': datetime.utcnow() + timedelta(hours=1)
    }, JWT_SECRET, algorithm=JWT_ALGORITHM)

    return {"token": token}


# объявления

@app.post("/advertisement", status_code=201)
async def create_ad(payload: dict, user: dict = Depends(get_current_user)):
    title = payload.get("title")
    description = payload.get("description")
    if not title or not description:
        raise HTTPException(status_code=400, detail="Missing title or description")

    price = payload.get("price", 0.0)
    created_at = datetime.utcnow().isoformat()
    owner_id = user["user_id"]

    async with aiosqlite.connect(DB_NAME) as db:
        cursor = await db.execute(
            "INSERT INTO ads (title, description, price, created_at, owner_id) VALUES (?, ?, ?, ?, ?)",
            (title, description, price, created_at, owner_id)
        )
        await db.commit()
        ad_id = cursor.lastrowid

    return {"id": ad_id, "title": title, "owner_id": owner_id}


@app.get("/advertisement/{advertisement_id}")
async def get_ad(advertisement_id: int):
    async with aiosqlite.connect(DB_NAME) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM ads WHERE id = ?", (advertisement_id,)) as cursor:
            ad = await cursor.fetchone()

    if not ad:
        raise HTTPException(status_code=404, detail="Ad not found")
    return dict(ad)


@app.patch("/advertisement/{advertisement_id}")
async def update_ad(advertisement_id: int, payload: dict, user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DB_NAME) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM ads WHERE id = ?", (advertisement_id,)) as cursor:
            ad = await cursor.fetchone()

        if not ad:
            raise HTTPException(status_code=404, detail="Ad not found")

        if ad["owner_id"] != user["user_id"]:
            raise HTTPException(status_code=403, detail="Forbidden: Not your ad")

        title = payload.get("title", ad["title"])
        description = payload.get("description", ad["description"])
        price = payload.get("price", ad["price"])

        await db.execute(
            "UPDATE ads SET title = ?, description = ?, price = ? WHERE id = ?",
            (title, description, price, advertisement_id)
        )
        await db.commit()

    return {"id": advertisement_id, "title": title, "description": description, "price": price}


@app.delete("/advertisement/{advertisement_id}")
async def delete_ad(advertisement_id: int, user: dict = Depends(get_current_user)):
    async with aiosqlite.connect(DB_NAME) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM ads WHERE id = ?", (advertisement_id,)) as cursor:
            ad = await cursor.fetchone()

        if not ad:
            raise HTTPException(status_code=404, detail="Ad not found")

        if ad["owner_id"] != user["user_id"]:
            raise HTTPException(status_code=403, detail="Forbidden: Not your ad")

        await db.execute("DELETE FROM ads WHERE id = ?", (advertisement_id,))
        await db.commit()

    return {"status": "ok", "deleted_id": advertisement_id}


@app.get("/advertisement")
async def search_ads(
        title: Optional[str] = Query(None),
        max_price: Optional[float] = Query(None)
):
    # Поиск тоже перевели на SQL, чтобы не грузить всё в память
    query = "SELECT * FROM ads WHERE 1=1"
    params = []

    if title:
        query += " AND title LIKE ?"
        params.append(f"%{title}%")
    if max_price is not None:
        query += " AND price <= ?"
        params.append(max_price)

    async with aiosqlite.connect(DB_NAME) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(query, tuple(params)) as cursor:
            rows = await cursor.fetchall()

    return [dict(r) for r in rows]