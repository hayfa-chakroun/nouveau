 # script/create_admin.py
from pymongo import MongoClient
from werkzeug.security import generate_password_hash
import os
from datetime import datetime

client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
db = client["threat_intel"]
users = db["users"]

# Créer un admin par défaut
admin_user = {
    "_id": "admin-user-id",
    "username": "hayfa",
    "email": "admin@threatdashboard.com",
    "password": generate_password_hash("yesyes"),
    "role": "admin",
    "created_at": datetime.utcnow()
}

users.update_one({"_id": admin_user["_id"]}, {"$set": admin_user}, upsert=True)
print("Admin user created: admin/admin123")