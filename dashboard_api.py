#!/usr/bin/env python3
from flask import Flask, jsonify, request, render_template
from pymongo import MongoClient
from datetime import datetime, timedelta
from bson import json_util
import json
import logging
from dotenv import load_dotenv
import os
from flask import session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import uuid
import re
import secrets
import subprocess
import threading
import time
load_dotenv()

# Créer l'instance Flask
app = Flask(__name__)
# Variables globales pour suivre l'état d'exécution
script_status = {
    "running": False,
    "pid": None,
    "output": "",
    "last_run": None
}
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dabc39b572cba8dc37455cb93be07c0d")
app.config['TEMPLATES_AUTO_RELOAD'] = True

# Configuration logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ThreatDashboard")
# Connexion MongoDB
client = MongoClient(os.getenv("MONGO_URI", "mongodb://localhost:27017/"))
db = client["threat_intel"]
users_collection = db["users"]

# Configuration des domaines autorisés
ALLOWED_DOMAINS = ['oddo-bhf.com', 'oddo.fr', 'bhf.com']

def init_database():
    """Initialise la base de données avec l'utilisateur admin"""
    try:
        # Vérifier si la collection users existe, sinon la créer
        if "users" not in db.list_collection_names():
            db.create_collection("users")
            print("✅ Collection 'users' créée")

        # Vérifier si l'admin existe déjà
        admin_user = users_collection.find_one({"username": "admin"})
        
        if not admin_user:
            admin_data = {
                "_id": str(uuid.uuid4()),
                "username": "admin",
                "email": "admin@threatdashboard.com",
                "password": generate_password_hash("admin123"),
                "role": "admin",
                "created_at": datetime.utcnow()
            }
            
            users_collection.insert_one(admin_data)
            print("✅ Utilisateur admin créé: admin/admin123")
        else:
            print("✅ Utilisateur admin existe déjà")
            
    except Exception as e:
        print(f"❌ Erreur initialisation base de données: {str(e)}")

# Appeler cette fonction au démarrage
init_database()

# Routes pour les pages HTML
@app.route("/")
def dashboard():
    if not session.get('user_id'):
        return render_template('index.html')
    return render_template('index.html')

@app.route("/threats")
def threats_page():
    """Page de liste des menaces"""
    if not session.get('user_id'):
        return render_template('index.html')
    return render_template('threats.html')

@app.route("/map")
def map_page():
    """Page de la carte mondiale"""
    if not session.get('user_id'):
        return render_template('index.html')
    return render_template('map.html')
@app.route("/signup/oddo")
def signup_oddo_page():
    """Page d'inscription spécifique Oddo Bhf"""
    if session.get('user_id'):
        return redirect(url_for('dashboard'))
    return render_template('signup_oddo.html')

@app.before_request
def require_login():
    # Routes qui ne nécessitent pas d'authentification
    public_routes = ['login', 'signup_oddo', 'static', 'debug_session', 'debug_test']
    api_routes = ['get_stats', 'get_threats', 'get_ip_details', 'get_sources_info', 
                 'get_top_ips', 'get_top_threat_types', 'get_tunisia_data', 
                 'get_global_heatmap', 'get_ip_geolocation', 'search_threats',
                 'check_auth', 'logout']
    
    # Pour les routes API, on retourne une erreur JSON au lieu de rediriger
    if (request.endpoint not in public_routes and 
        request.endpoint not in api_routes and 
        not session.get('user_id')):
        if request.path.startswith('/api/'):
            return jsonify({"error": "Authentication required"}), 401
        # Pour les pages, on laisse index.html gérer l'affichage du formulaire
        return

# Middleware pour vérifier les employés Oddo Bhf
@app.before_request
def check_oddo_access():
    """Vérifie l'accès aux routes spécifiques Oddo"""
    if request.endpoint in ['oddo_dashboard', 'oddo_reports']:
        if session.get('company') != 'Oddo Bhf' and session.get('role') != 'admin':
            return jsonify({"error": "Accès réservé aux employés Oddo Bhf"}), 403

# Routes API
@app.route("/api/threats")
def get_threats():
    """Renvoie les menaces avec pagination"""
    try:
        min_score = int(request.args.get('min_score', 50))
        source_filter = request.args.get('source')
        country_filter = request.args.get('country')
        page = int(request.args.get('page', 1))
        per_page = min(int(request.args.get('per_page', 50)), 50000)

        query = {"status": "analyzed", "threat_score": {"$gte": min_score}}
        if source_filter:
            query["source"] = source_filter
        if country_filter:
            query["metadata.geo.country"] = country_filter

        # Compter le total
        total = db.ips.count_documents(query)
        total_pages = (total + per_page - 1) // per_page

        # Validation de la page
        if page < 1:
            page = 1
        elif page > total_pages and total_pages > 0:
            page = total_pages

        pipeline = [
            {"$match": query},
            {"$sort": {"threat_score": -1, "last_updated": -1}},
            {"$skip": (page - 1) * per_page},
            {"$limit": per_page},
            {"$project": {
                "_id": 0, "ip": 1, "source": 1, "type": 1,
                "threat_score": 1, "reliability": 1, "last_updated": 1,
                "timestamp": 1, "metadata": 1
            }}
        ]
        
        results = list(db.ips.aggregate(pipeline))
        logger.info(f"📊 {len(results)} menaces trouvées (page {page}/{total_pages}, total: {total})")
        
        return jsonify({
            "threats": json.loads(json_util.dumps(results)),
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": total_pages
        })
    
    except Exception as e:
        logger.error(f"Erreur /threats: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/stats")
def get_stats():
    """Statistiques globales améliorées"""
    try:
        top_france_types = list(db.ips.aggregate([
            {"$match": {"metadata.geo.country": "France"}},
            {"$group": {
                "_id": "$type",
                "count": {"$sum": 1}
            }},
            {"$sort": {"count": -1}},
            {"$limit": 10}
        ]))
        
        top_tunisia_types = list(db.ips.aggregate([
            {"$match": {"metadata.geo.country": "Tunisia"}},
            {"$group": {
                "_id": "$type",
                "count": {"$sum": 1}
            }},
            {"$sort": {"count": -1}},
            {"$limit": 10}
        ]))

        stats = {
            "total_ips": db.ips.count_documents({}),
            "analyzed_ips": db.ips.count_documents({"status": "analyzed"}),
            "sources_distribution": list(db.ips.aggregate([
                {"$group": {"_id": "$source", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}}
            ])),
            "threat_levels": list(db.ips.aggregate([
                {"$bucket": {
                    "groupBy": "$threat_score",
                    "boundaries": [0, 50, 70, 85, 95, 100],
                    "default": "unknown",
                    "output": {"count": {"$sum": 1}}
                }},
                {"$sort": {"_id": 1}}
            ])),
            "reliability_stats": list(db.ips.aggregate([
                {"$group": {"_id": "$reliability", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}}
            ])),
            "top_countries": list(db.ips.aggregate([
                {"$match": {"metadata.geo.country": {"$exists": True}}},
                {"$group": {
                    "_id": "$metadata.geo.country",
                    "count": {"$sum": 1},
                    "avg_score": {"$avg": "$threat_score"}
                }},
                {"$sort": {"count": -1}},
                {"$limit": 10}
            ])),
            "top_france_types": top_france_types,
            "top_tunisia_types": top_tunisia_types,
            "threat_types": list(db.ips.aggregate([
                {"$group": {
                    "_id": "$type",
                    "count": {"$sum": 1},
                    "avg_score": {"$avg": "$threat_score"}
                }},
                {"$sort": {"count": -1}},
                {"$limit": 10}
            ]))
        }
        
        return json.loads(json_util.dumps(stats))
    except Exception as e:
        logger.error(f"Erreur /stats: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/debug/stats")
def debug_stats():
    """Endpoint de débogage pour vérifier le format des données"""
    try:
        top_france_types = list(db.ips.aggregate([
            {"$match": {"metadata.geo.country": "France"}},
            {"$group": {
                "_id": "$type",
                "count": {"$sum": 1}
            }},
            {"$sort": {"count": -1}},
            {"$limit": 5}
        ]))
        
        return jsonify({
            "message": "Données de débogage",
            "top_france_types": top_france_types,
            "example_data": [
                {"_id": "malware", "count": 150},
                {"_id": "phishing", "count": 75},
                {"_id": "brute_force", "count": 50}
            ]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ip/<address>")
def get_ip_details(address):
    """Détails pour une IP spécifique"""
    try:
        result = db.ips.find_one({"ip": address})
        if not result:
            return jsonify({"error": "IP not found"}), 404
        return json.loads(json_util.dumps(result))
    except Exception as e:
        logger.error(f"Erreur /ip/{address}: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/sources")
def get_sources_info():
    """Information sur les sources de données"""
    sources_info = {
        "otx": {
            "name": "OTX AlienVault",
            "reliability": "very_high",
            "description": "Plateforme collaborative de threat intelligence"
        },
        "threatfox": {
            "name": "ThreatFox by Abuse.ch",
            "reliability": "high",
            "description": "Base de données d'IOCs malveillants"
        },
        "feodo": {
            "name": "Feodo Tracker",
            "reliability": "very_high",
            "description": "Spécialisé dans les botnets C2"
        },
        "blocklist": {
            "name": "Blocklist.de",
            "reliability": "medium",
            "description": "Liste d'IPs d'attaques détectées"
        },
        "tor_nodes": {
            "name": "Tor Exit Nodes",
            "reliability": "medium",
            "description": "Liste des nœuds de sortie Tor"
        }
    }
    return jsonify(sources_info)

@app.route("/api/top/ips")
def get_top_ips():
    """Top 10 des IPs les plus menaçantes"""
    try:
        pipeline = [
            {"$sort": {"threat_score": -1}},
            {"$limit": 10},
            {"$project": {
                "_id": 0,
                "ip": 1,
                "threat_score": 1,
                "source": 1,
                "type": 1,
                "metadata.geo.country": 1,
                "metadata.geo.city": 1
            }}
        ]
        results = list(db.ips.aggregate(pipeline))
        return json.loads(json_util.dumps(results))
    except Exception as e:
        logger.error(f"Erreur /top/ips: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/top/types")
def get_top_threat_types():
    """Top 10 des types de menaces"""
    try:
        pipeline = [
            {"$group": {
                "_id": "$type",
                "count": {"$sum": 1},
                "avg_score": {"$avg": "$threat_score"}
            }},
            {"$sort": {"count": -1}},
            {"$limit": 10},
            {"$project": {
                "threat_type": "$_id",
                "count": 1,
                "avg_score": 1,
                "_id": 0
            }}
        ]
        results = list(db.ips.aggregate(pipeline))
        return json.loads(json_util.dumps(results))
    except Exception as e:
        logger.error(f"Erreur /top/types: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/tunisia")
def get_tunisia_data():
    """Données des menaces concernant la Tunisie"""
    try:
        pipeline = [
            {"$match": {"metadata.geo.is_tunisia": True}},
            {"$group": {
                "_id": "$type",
                "count": {"$sum": 1},
                "avg_threat_score": {"$avg": "$threat_score"},
                "cities": {"$addToSet": "$metadata.geo.city"}
            }},
            {"$sort": {"count": -1}},
            {"$project": {
                "threat_type": "$_id",
                "count": 1,
                "avg_threat_score": 1,
                "cities": 1,
                "_id": 0
            }}
        ]
        results = list(db.ips.aggregate(pipeline))
        return json.loads(json_util.dumps(results))
    except Exception as e:
        logger.error(f"Erreur /tunisia: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/heatmap")
def get_global_heatmap():
    """Carte thermique des menaces mondiale"""
    try:
        pipeline = [
            {"$match": {"metadata.geo.country": {"$exists": True}}},
            {"$group": {
                "_id": "$metadata.geo.country",
                "threat_count": {"$sum": 1},
                "avg_threat_score": {"$avg": "$threat_score"}
            }},
            {"$sort": {"threat_count": -1}},
            {"$project": {
                "country": "$_id",
                "threat_count": 1,
                "avg_threat_score": 1,
                "_id": 0
            }}
        ]
        results = list(db.ips.aggregate(pipeline))
        return json.loads(json_util.dumps(results))
    except Exception as e:
        logger.error(f"Erreur /heatmap: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/ip/geo/<address>")
def get_ip_geolocation(address):
    """Géolocalisation d'une IP spécifique"""
    try:
        result = db.ips.find_one(
            {"ip": address},
            {"metadata.geo": 1, "ip": 1, "_id": 0}
        )
        if not result or 'metadata' not in result:
            return jsonify({"error": "Geolocation data not found"}), 404
        return jsonify({
            "ip": address,
            "geolocation": result.get('metadata', {}).get('geo', {})
        })
    except Exception as e:
        logger.error(f"Erreur /ip/geo/{address}: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/search")
def search_threats():
    """Recherche avancée de menaces"""
    try:
        ip_query = request.args.get('ip')
        country_query = request.args.get('country')
        type_query = request.args.get('type')
        min_score = int(request.args.get('min_score', 0))
        max_score = int(request.args.get('max_score', 100))
        
        query = {
            "threat_score": {"$gte": min_score, "$lte": max_score}
        }
        
        if ip_query:
            query["ip"] = {"$regex": ip_query, "$options": "i"}
        if country_query:
            query["metadata.geo.country"] = {"$regex": country_query, "$options": "i"}
        if type_query:
            query["type"] = {"$regex": type_query, "$options": "i"}
        
        results = list(db.ips.find(query, {
            "_id": 0,
            "ip": 1,
            "source": 1,
            "type": 1,
            "threat_score": 1,
            "reliability": 1,
            "timestamp": 1,
            "metadata.geo": 1
        }).limit(100).sort("threat_score", -1))
        
        return json.loads(json_util.dumps(results))
    except Exception as e:
        logger.error(f"Erreur /search: {str(e)}")
        return jsonify({"error": str(e)}), 500

# Fonctions pour le système d'invitation
def generate_invitation_code():
    """Génère un code d'invitation unique"""
    return secrets.token_urlsafe(16).upper()

def validate_invitation_code(code):
    """Valide un code d'invitation"""
    valid_codes = ["ODDO-2024-INVITE", "BHF-SECURITY-2024", "ODDO-INTERNAL-ACCESS"]
    return code in valid_codes

def mark_invitation_code_used(code, user_id):
    """Marque un code d'invitation comme utilisé"""
    logger.info(f"Code d'invitation {code} utilisé par l'utilisateur {user_id}")

@app.route("/api/admin/generate-invite", methods=["POST"])
def generate_invite():
    """Génère un nouveau code d'invitation (admin seulement)"""
    try:
        if session.get('role') != 'admin':
            return jsonify({"error": "Accès non autorisé"}), 403
        
        code = generate_invitation_code()
        logger.info(f"🎫 Nouveau code généré: {code}")
        
        return jsonify({
            "invitation_code": code,
            "message": "Code d'invitation généré"
        }), 200
        
    except Exception as e:
        logger.error(f"Erreur génération invite: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/oddo/dashboard")
def oddo_dashboard():
    """Dashboard spécifique Oddo Bhf"""
    try:
        oddo_stats = {
            "total_oddo_threats": db.ips.count_documents({"metadata.company": "Oddo Bhf"}),
            "oddo_high_risk": db.ips.count_documents({
                "metadata.company": "Oddo Bhf", 
                "threat_score": {"$gte": 85}
            }),
            "recent_oddo_attacks": list(db.ips.find(
                {"metadata.company": "Oddo Bhf"}
            ).sort("timestamp", -1).limit(10))
        }
        
        return jsonify(oddo_stats), 200
        
    except Exception as e:
        logger.error(f"Erreur dashboard Oddo: {str(e)}")
        return jsonify({"error": str(e)}), 500
@app.route("/login")
def login_page():
    """Page de connexion"""
    if session.get('user_id'):
        return redirect(url_for('dashboard'))
    return render_template('index.html')
# Routes d'authentification
@app.route("/api/auth/login", methods=["POST"])
def login():
    """Connexion d'un utilisateur"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({"error": "Nom d'utilisateur et mot de passe requis"}), 400
        
        user = users_collection.find_one({"$or": [{"username": username}, {"email": username}]})
        
        if not user:
            return jsonify({"error": "Identifiants invalides"}), 401
        
        if not check_password_hash(user['password'], password):
            return jsonify({"error": "Identifiants invalides"}), 401
        
        # Créer la session
        session['user_id'] = user['_id']
        session['username'] = user['username']
        session['role'] = user.get('role', 'user')
        session['company'] = user.get('company', '')
        
        return jsonify({
            "message": "Connexion réussie",
            "user": {
                "id": user['_id'],
                "username": user['username'],
                "email": user['email'],
                "role": user.get('role', 'user'),
                "company": user.get('company', '')
            }
        }), 200
        
    except Exception as e:
        logger.error(f"Erreur login: {str(e)}")
        return jsonify({"error": "Erreur interne du serveur"}), 500

@app.route("/api/auth/logout")
def logout():
    """Déconnexion"""
    session.clear()
    return jsonify({"message": "Déconnexion réussie"}), 200

@app.route("/api/auth/check")
def check_auth():
    """Vérifier l'état de l'authentification"""
    if 'user_id' in session:
        user = users_collection.find_one({"_id": session['user_id']})
        if user:
            return jsonify({
                "authenticated": True,
                "user": {
                    "id": user['_id'],
                    "username": user['username'],
                    "email": user['email'],
                    "role": user.get('role', 'user'),
                    "company": user.get('company', '')
                }
            }), 200
    
    return jsonify({"authenticated": False}), 200

@app.route("/api/auth/signup/oddo", methods=["POST"])
def signup_oddo():
    """Inscription spécifique pour les employés Oddo Bhf"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        email = data.get('email')
        employee_id = data.get('employee_id')
        invitation_code = data.get('invitation_code')
        
        if not all([username, password, email, employee_id, invitation_code]):
            return jsonify({"error": "Tous les champs sont requis"}), 400
        
        email_domain = email.split('@')[-1].lower()
        if email_domain not in ALLOWED_DOMAINS:
            return jsonify({"error": "Seules les adresses email Oddo Bhf sont autorisées"}), 400
        
        if not validate_invitation_code(invitation_code):
            return jsonify({"error": "Code d'invitation invalide ou expiré"}), 400
        
        if users_collection.find_one({"$or": [{"username": username}, {"email": email}, {"employee_id": employee_id}]}):
            return jsonify({"error": "Utilisateur, email ou ID employé déjà existant"}), 409
        
        if not re.match(r'^ODDO-\d{5}$', employee_id):
            return jsonify({"error": "Format d'ID employé invalide. Format attendu: ODDO-12345"}), 400
        
        user_id = str(uuid.uuid4())
        hashed_password = generate_password_hash(password)
        
        user_data = {
            "_id": user_id,
            "username": username,
            "email": email,
            "password": hashed_password,
            "employee_id": employee_id,
            "company": "Oddo Bhf",
            "department": data.get('department', 'Non spécifié'),
            "role": "oddo_employee",
            "created_at": datetime.utcnow(),
            "is_active": True,
            "last_login": None,
            "invitation_code": invitation_code
        }
        
        users_collection.insert_one(user_data)
        mark_invitation_code_used(invitation_code, user_id)
        
        logger.info(f"🎉 Nouvel employé Oddo Bhf inscrit: {username} ({employee_id})")
        
        return jsonify({
            "message": "Compte créé avec succès. Bienvenue chez Oddo Bhf!",
            "user": {
                "id": user_id,
                "username": username,
                "email": email,
                "employee_id": employee_id,
                "company": "Oddo Bhf"
            }
        }), 201
        
    except Exception as e:
        logger.error(f"Erreur signup Oddo: {str(e)}")
        return jsonify({"error": str(e)}), 500
       
@app.route("/api/map/all-threats")
def get_all_map_threats():
    """Renvoie TOUTES les menaces pour la carte SANS AUCUNE limite"""
    try:
        min_score = int(request.args.get('min_score', 0))
        source_filter = request.args.get('source')
        country_filter = request.args.get('country')

        query = {"status": "analyzed"}
        
        if min_score > 0:
            query["threat_score"] = {"$gte": min_score}
        
        if source_filter and source_filter != 'all':
            if source_filter == 'otx':
                query["source"] = {"$regex": "otx|alienvault", "$options": "i"}
            elif source_filter == 'threatfox':
                query["source"] = {"$regex": "threatfox|abuse", "$options": "i"}
            elif source_filter == 'feodo':
                query["source"] = {"$regex": "feodo", "$options": "i"}
            elif source_filter == 'blocklist':
                query["source"] = {"$regex": "blocklist", "$options": "i"}
            elif source_filter == 'tor_nodes':
                query["source"] = {"$regex": "tor", "$options": "i"}
            else:
                query["source"] = source_filter
        
        if country_filter and country_filter != 'all':
            query["metadata.geo.country"] = country_filter

        # SUPPRIMER TOUTES LES LIMITES - utiliser un curseur pour toutes les données
        pipeline = [
            {"$match": query},
            {"$sort": {"threat_score": -1, "last_updated": -1}},
            {"$project": {
                "_id": 0, "ip": 1, "source": 1, "type": 1,
                "threat_score": 1, "reliability": 1, "last_updated": 1,
                "timestamp": 1, "metadata": 1
            }}
        ]
        
        # Utiliser allowDiskUse et un grand batchSize pour les grands datasets
        results = list(db.ips.aggregate(pipeline, allowDiskUse=True, batchSize=50000))
        total = db.ips.count_documents(query)
        
        logger.info(f"🗺️ TOUTES les menaces chargées: {len(results)} (total dans DB: {total})")
        
        # Log de la répartition des scores
        high_risk = len([t for t in results if t.get('threat_score', 0) >= 85])
        medium_risk = len([t for t in results if 70 <= t.get('threat_score', 0) < 85])
        low_risk = len([t for t in results if t.get('threat_score', 0) < 70])
        
        logger.info(f"📊 Répartition - Haut: {high_risk}, Moyen: {medium_risk}, Faible: {low_risk}")
        
        return jsonify({
            "threats": json.loads(json_util.dumps(results)),
            "total": total,
            "high_risk_count": high_risk,
            "medium_risk_count": medium_risk,
            "low_risk_count": low_risk
        })
    
    except Exception as e:
        logger.error(f"Erreur /map/all-threats: {str(e)}")
        return jsonify({"error": str(e)}), 500
def run_script_in_background():
    """Exécute le script en arrière-plan avec mise à jour en temps réel"""
    global script_status
    
    try:
        # Chemin absolu vers le script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        script_path = os.path.join(base_dir, 'run_all.py')
        
        logger.info(f"Exécution du script: {script_path}")
        
        # Vérifier si le fichier existe
        if not os.path.exists(script_path):
            script_status["output"] = f"Erreur: Le fichier {script_path} n'existe pas."
            script_status["running"] = False
            return
        
        # Initialiser le statut
        script_status["pid"] = None
        script_status["running"] = True
        script_status["output"] = "🟡 Démarrage du script run_all.py...\n"
        script_status["last_run"] = datetime.utcnow().isoformat()
        
        # Exécuter le script avec gestion d'encodage
        process = subprocess.Popen(
            ['python', script_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=1,
            cwd=base_dir  # Exécuter depuis le répertoire du script
        )
        
        script_status["pid"] = process.pid
        
        # Lire la sortie en temps réel
        output_lines = []
        while True:
            line = process.stdout.readline()
            if not line and process.poll() is not None:
                break
            if line:
                try:
                    # Essayer de décoder en UTF-8 d'abord
                    decoded_line = line.decode('utf-8')
                except UnicodeDecodeError:
                    try:
                        # Si UTF-8 échoue, essayer Latin-1
                        decoded_line = line.decode('latin-1')
                    except UnicodeDecodeError:
                        # Si tout échoue, utiliser un replacement character
                        decoded_line = line.decode('utf-8', errors='replace')
                
                # Ajouter la ligne avec un timestamp
                timestamp = datetime.now().strftime("%H:%M:%S")
                formatted_line = f"[{timestamp}] {decoded_line}"
                
                output_lines.append(formatted_line)
                if len(output_lines) > 200:  # Garder seulement les 200 dernières lignes
                    output_lines.pop(0)
                
                # Mettre à jour le statut
                script_status["output"] = "".join(output_lines)
        
        # Récupérer le code de sortie
        process.wait()
        exit_code = process.returncode
        
        # Ajouter le résultat final
        if exit_code == 0:
            script_status["output"] += f"\n✅ Script exécuté avec succès (code: {exit_code})"
        else:
            script_status["output"] += f"\n❌ Script terminé avec une erreur (code: {exit_code})"
        
        script_status["running"] = False
        logger.info(f"Script run_all.py terminé avec le code: {exit_code}")
        
    except Exception as e:
        error_msg = f"❌ Erreur: {str(e)}"
        script_status["output"] += f"\n{error_msg}"
        script_status["running"] = False
        logger.error(f"Erreur exécution script: {error_msg}")
        # Routes pour l'exécution de run_all.py
@app.route('/api/run-all', methods=['POST'])
def run_all_script():
    """Endpoint pour exécuter le script run_all.py"""
    try:
        if script_status["running"]:
            return jsonify({
                "status": "already_running",
                "message": "Le script est déjà en cours d'exécution",
                "pid": script_status["pid"]
            }), 409
        
        # Démarrer le script dans un thread séparé
        thread = threading.Thread(target=run_script_in_background)
        thread.daemon = True
        thread.start()
        
        # Attendre un peu que le statut soit mis à jour
        time.sleep(0.5)
        
        return jsonify({
            "status": "started",
            "message": "Démarrage du script run_all.py",
            "pid": script_status["pid"]
        }), 200
        
    except Exception as e:
        logger.error(f"Erreur exécution run_all: {str(e)}")
        return jsonify({
            "status": "error",
            "message": f"Erreur lors du démarrage: {str(e)}"
        }), 500

@app.route('/api/run-status', methods=['GET'])
def run_status():
    """Endpoint pour vérifier l'état d'exécution du script"""
    return jsonify(script_status)

def run_script_in_background():
    """Exécute le script en arrière-plan avec mise à jour en temps réel"""
    global script_status
    
    try:
        # Chemin absolu vers le script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        script_path = os.path.join(base_dir, 'run_all.py')
        
        logger.info(f"Exécution du script: {script_path}")
        
        # Vérifier si le fichier existe
        if not os.path.exists(script_path):
            script_status["output"] = f"Erreur: Le fichier {script_path} n'existe pas."
            script_status["running"] = False
            return
        
        # Initialiser le statut
        script_status["pid"] = None
        script_status["running"] = True
        script_status["output"] = "🟡 Démarrage du script run_all.py...\n"
        script_status["last_run"] = datetime.utcnow().isoformat()
        
        # Exécuter le script avec gestion d'encodage
        process = subprocess.Popen(
            ['python', script_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=1,
            cwd=base_dir  # Exécuter depuis le répertoire du script
        )
        
        script_status["pid"] = process.pid
        
        # Lire la sortie en temps réel avec gestion d'encodage robuste
        output_lines = []
        while True:
            line = process.stdout.readline()
            if not line and process.poll() is not None:
                break
            if line:
                try:
                    # Essayer de décoder en UTF-8 d'abord
                    decoded_line = line.decode('utf-8')
                except UnicodeDecodeError:
                    try:
                        # Si UTF-8 échoue, essayer Latin-1 (ISO-8859-1)
                        decoded_line = line.decode('latin-1')
                    except UnicodeDecodeError:
                        # Si tout échoue, utiliser un replacement character
                        decoded_line = line.decode('utf-8', errors='replace')
                
                # Ajouter la ligne avec un timestamp
                timestamp = datetime.now().strftime("%H:%M:%S")
                formatted_line = f"[{timestamp}] {decoded_line}"
                
                output_lines.append(formatted_line)
                if len(output_lines) > 200:  # Garder seulement les 200 dernières lignes
                    output_lines.pop(0)
                
                # Mettre à jour le statut
                script_status["output"] = "".join(output_lines)
        
        # Récupérer le code de sortie
        process.wait()
        exit_code = process.returncode
        
        # Ajouter le résultat final
        if exit_code == 0:
            script_status["output"] += f"\n✅ Script exécuté avec succès (code: {exit_code})"
        else:
            script_status["output"] += f"\n❌ Script terminé avec une erreur (code: {exit_code})"
        
        script_status["running"] = False
        logger.info(f"Script run_all.py terminé avec le code: {exit_code}")
        
    except Exception as e:
        error_msg = f"❌ Erreur: {str(e)}"
        script_status["output"] += f"\n{error_msg}"
        script_status["running"] = False
        logger.error(f"Erreur exécution script: {error_msg}")

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"
    )