from pymongo import MongoClient
import os
client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))# Test de connexion MongoDB simple
print("🔍 Test de connexion MongoDB...")
try:
    # Vérifie si la base de données existe
    db_names = client.list_database_names()
    print(f"✅ Connecté à MongoDB - Bases disponibles: {db_names}")
    
    # Vérifie si notre base existe
    if "threat_intel" in db_names:
        print("✅ Base 'threat_intel' trouvée")
    else:
        print("⚠️  Base 'threat_intel' non trouvée")
        
except Exception as e:
    print(f"❌ Erreur de connexion: {e}")