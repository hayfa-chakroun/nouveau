#!/usr/bin/env python3
from pymongo import MongoClient
import os

client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
db = client["threat_intel"]

print("📊 Vérification de la base de données...")
print(f"Collections: {db.list_collection_names()}")

if "users" in db.list_collection_names():
    users = db["users"]
    admin = users.find_one({"username": "hayfa"})
    
    if admin:
        print("✅ Admin trouvé:")
        print(f"  Username: {admin.get('username')}")
        print(f"  Email: {admin.get('email')}")
        print(f"  Role: {admin.get('role')}")
        print(f"  ID: {admin.get('_id')}")
    else:
        print("❌ Admin non trouvé")
        print("Utilisateurs dans la collection:")
        for user in users.find():
            print(f"  - {user.get('username')}")
else:
    print("❌ Collection 'users' n'existe pas")