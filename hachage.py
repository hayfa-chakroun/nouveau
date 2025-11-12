#!/usr/bin/env python3
from pymongo import MongoClient
from werkzeug.security import generate_password_hash
from datetime import datetime
import os

client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
db = client["threat_intel"]
users = db["users"]

# Regénérer le mot de passe avec la même méthode que Flask
new_password_hash = generate_password_hash("admin123")
print(f"🔑 Nouveau hash généré: {new_password_hash}")

# Mettre à jour l'utilisateur admin
result = users.update_one(
    {"username": "admin"},
    {"$set": {"password": new_password_hash}}
)

print(f"✅ Mot de passe mis à jour: {result.modified_count} document modifié")

# Vérifier
admin = users.find_one({"username": "admin"})
print(f"🔍 Hash actuel: {admin['password']}")