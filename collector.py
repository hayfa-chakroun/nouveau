#!/usr/bin/env python3
import requests
import pymongo
from datetime import datetime, timezone
import logging
import ipaddress
import os
import sys
from typing import List, Dict
from dotenv import load_dotenv
from pymongo.errors import PyMongoError
import time
import geoip2.database
import geoip2.errors
from pathlib import Path

load_dotenv()

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('collector.log', encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("ThreatCollector")

class ThreatCollector:
    def __init__(self):
        try:
            self.client = pymongo.MongoClient(os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017/"))
            # Testez la connexion
            self.client.admin.command('ping')
            logger.info("Connexion MongoDB réussie")
            
            self.db = self.client["threat_intel"]
            self.ips_col = self.db["ips"]
            
            # Vérifiez que la collection existe
            collections = self.db.list_collection_names()
            if "ips" not in collections:
                logger.warning("La collection 'ips' n'existe pas, elle sera créée automatiquement")
            else:
                count = self.ips_col.count_documents({})
                logger.info(f"Collection 'ips' existe avec {count} documents")
                
        except Exception as e:
            logger.error(f"Erreur connexion MongoDB: {str(e)}")
            raise
        
        # Initialisation de la base de données GeoIP
        self.geoip_reader = self._init_geoip()
        
        # Configuration des sources (sans VirusTotal)
        self.sources = {
            "otx": {
                "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
                "headers": {"X-OTX-API-KEY": os.getenv("OTX_API_KEY")},
                "parser": self.parse_otx,
                "enabled": bool(os.getenv("OTX_API_KEY")),
                "reliability": "very_high"
            },
            "threatfox": {
                "url": "https://threatfox.abuse.ch/export/json/recent/",
                "parser": self.parse_threatfox,
                "enabled": True,
                "reliability": "high"
            },
            "feodo": {
                "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
                "parser": self.parse_feodo,
                "enabled": True,
                "reliability": "very_high"
            },
            "blocklist": {
                "url": "https://lists.blocklist.de/lists/all.txt",
                "parser": self.parse_blocklist,
                "enabled": True,
                "reliability": "medium"
            },
            "tor_nodes": {
                "url": "https://check.torproject.org/torbulkexitlist",
                "parser": self.parse_tor_nodes,
                "enabled": True,
                "reliability": "medium"
            }
        }

    def _init_geoip(self):
        """Initialise le lecteur GeoIP"""
        try:
            geoip_path = Path("GeoLite2-City.mmdb")
            if geoip_path.exists():
                return geoip2.database.Reader(str(geoip_path))
            else:
                logger.warning("Base de données GeoIP non trouvée. La géolocalisation sera désactivée.")
                return None
        except Exception as e:
            logger.error(f"Erreur initialisation GeoIP: {str(e)}")
            return None

    def _is_valid_ip(self, ip: str) -> bool:
        """Valide une adresse IPv4"""
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    def get_geolocation(self, ip: str) -> dict:
        """Récupère les informations de géolocalisation pour une IP"""
        if not self.geoip_reader:
            return {}
        
        try:
            response = self.geoip_reader.city(ip)
            return {
                "country": response.country.name,
                "country_code": response.country.iso_code,
                "city": response.city.name,
                "latitude": response.location.latitude,
                "longitude": response.location.longitude,
                "timezone": response.location.time_zone,
                "is_tunisia": response.country.iso_code == "TN" if response.country.iso_code else False
            }
        except geoip2.errors.AddressNotFoundError:
            return {}
        except Exception as e:
            logger.error(f"Erreur géolocalisation IP {ip}: {str(e)}")
            return {}

    # Parsers pour chaque source
    def parse_otx(self, data: dict) -> List[Dict]:
        iocs = []
        try:
            for pulse in data.get("results", []):
                for indicator in pulse.get("indicators", []):
                    if indicator["type"] == "IPv4" and self._is_valid_ip(indicator["indicator"]):
                        iocs.append({
                            "ip": indicator["indicator"],
                            "source": "otx",
                            "type": "malware",
                            "reliability": "very_high",
                            "timestamp": datetime.now(timezone.utc),
                            "metadata": {
                                "pulse_id": pulse["id"],
                                "pulse_name": pulse["name"],
                                "tags": pulse.get("tags", [])
                            }
                        })
            logger.info(f"OTX: {len(iocs)} IOCs valides trouvés")
        except Exception as e:
            logger.error(f"Erreur parsing OTX: {str(e)}", exc_info=True)
        return iocs

    def parse_threatfox(self, data: dict) -> List[Dict]:
        iocs = []
        try:
            for item in data.get("data", []):
                if item["ioc_type"] == "ip:port":
                    ip = item["ioc"].split(":")[0]
                    if self._is_valid_ip(ip):
                        iocs.append({
                            "ip": ip,
                            "source": "threatfox",
                            "type": item.get("malware", "unknown"),
                            "reliability": "high",
                            "timestamp": datetime.now(timezone.utc),
                            "metadata": {
                                "confidence_level": item.get("confidence_level"),
                                "tags": item.get("tags", [])
                            }
                        })
            logger.info(f"ThreatFox: {len(iocs)} IOCs valides trouvés")
        except Exception as e:
            logger.error(f"Erreur parsing ThreatFox: {str(e)}", exc_info=True)
        return iocs

    def parse_feodo(self, text: str) -> List[Dict]:
        iocs = []
        try:
            for line in text.splitlines():
                if line.startswith("#") or not line.strip():
                    continue
                ip = line.strip()
                if self._is_valid_ip(ip):
                    iocs.append({
                        "ip": ip,
                        "source": "feodo",
                        "type": "botnet",
                        "reliability": "very_high",
                        "timestamp": datetime.now(timezone.utc),
                        "metadata": {
                            "threat": "Feodo Botnet C2"
                        }
                    })
            logger.info(f"Feodo: {len(iocs)} IOCs valides trouvés")
        except Exception as e:
            logger.error(f"Erreur parsing Feodo: {str(e)}", exc_info=True)
        return iocs

    def parse_blocklist(self, text: str) -> List[Dict]:
        iocs = []
        try:
            for line in text.splitlines():
                if not line.strip():
                    continue
                ip = line.strip()
                if self._is_valid_ip(ip):
                    iocs.append({
                        "ip": ip,
                        "source": "blocklist",
                        "type": "bruteforce",
                        "reliability": "medium",
                        "timestamp": datetime.now(timezone.utc),
                        "metadata": {
                            "threat": "Bruteforce/SSH attacks"
                        }
                    })
            logger.info(f"Blocklist: {len(iocs)} IOCs valides trouvés")
        except Exception as e:
            logger.error(f"Erreur parsing Blocklist: {str(e)}", exc_info=True)
        return iocs

    def parse_tor_nodes(self, text: str) -> List[Dict]:
        iocs = []
        try:
            for line in text.splitlines():
                if not line.strip():
                    continue
                ip = line.strip()
                if self._is_valid_ip(ip):
                    iocs.append({
                        "ip": ip,
                        "source": "tor_nodes",
                        "type": "tor_exit_node",
                        "reliability": "medium",
                        "timestamp": datetime.now(timezone.utc),
                        "metadata": {
                            "threat": "Tor Exit Node"
                        }
                    })
            logger.info(f"Tor Nodes: {len(iocs)} IOCs valides trouvés")
        except Exception as e:
            logger.error(f"Erreur parsing Tor Nodes: {str(e)}", exc_info=True)
        return iocs

    def fetch_source(self, source_name: str, config: dict) -> object:
        """Récupère les données d'une source"""
        try:
            logger.info(f"Collecte depuis {source_name}...")
            response = requests.get(
                config["url"],
                headers=config.get("headers", {}),
                timeout=30
            )
            response.raise_for_status()
            if 'json' in response.headers.get('Content-Type', ''):
                return response.json()
            return response.text
        except Exception as e:
            logger.error(f"Erreur avec {source_name}: {str(e)}", exc_info=True)
            return None

    def calculate_threat_score(self, source: str, metadata: dict) -> int:
        """Calcule un score de menace basé sur la source et les métadonnées"""
        base_scores = {
            "feodo": 100,  # Botnet C2 - certitude absolue
            "threatfox": 90,  # Analyses manuelles - très fiable
            "otx": 85,  # Experts crowdsourcés - haute confiance
            "blocklist": 70,  # Détections automatiques - moyenne
            "tor_nodes": 60  # Contextuel - moyenne-basse
        }
        score = base_scores.get(source, 50)

        # Ajustements basés sur les métadonnées
        if source == "otx" and metadata.get("tags"):
            score += len(metadata["tags"]) * 2  # Plus de tags = plus de confiance
        if source == "threatfox" and metadata.get("confidence_level"):
            score += metadata["confidence_level"] / 10

        return min(score, 100)  # Maximum 100

    def save_iocs(self, iocs: List[Dict]):
        """Sauvegarde les IOCs un par un - 100% fiable"""
        if not iocs:
            logger.warning("Aucun IOC à sauvegarder")
            return
        
        logger.info(f"Début sauvegarde de {len(iocs)} IOCs...")
        
        saved_count = 0
        error_count = 0
        start_time = time.time()
        
        for i, ioc in enumerate(iocs):
            try:
                # Géolocalisation
                geo_data = self.get_geolocation(ioc["ip"])
                
                # Calcul du score de menace
                threat_score = self.calculate_threat_score(
                    ioc["source"], ioc.get("metadata", {})
                )
                
                # Préparer le document complet
                full_document = {
                    "ip": ioc["ip"],
                    "source": ioc["source"],
                    "type": ioc["type"],
                    "reliability": ioc["reliability"],
                    "timestamp": ioc["timestamp"],
                    "status": "analyzed",
                    "threat_score": threat_score,
                    "last_updated": datetime.now(timezone.utc),
                    "metadata": {
                        **ioc.get("metadata", {}),
                        **({"geo": geo_data} if geo_data else {})
                    }
                }
                
                # ⚡ SAUVEGARDE INDIVIDUELLE - GARANTIE !
                self.ips_col.replace_one(
                    {"ip": ioc["ip"]},
                    full_document,
                    upsert=True
                )
                
                saved_count += 1
                
                # Afficher progression tous les 1000 documents
                if saved_count % 1000 == 0:
                    elapsed = time.time() - start_time
                    logger.info(f"{saved_count}/{len(iocs)} documents ({saved_count/len(iocs)*100:.1f}%) - {elapsed:.1f}s")
                    
            except Exception as e:
                error_count += 1
                if error_count <= 5:  # Log seulement les 5 premières erreurs
                    logger.error(f"Erreur sur {ioc.get('ip', 'unknown')}: {str(e)}")
        
        # 📊 RAPPORT FINAL
        total_time = time.time() - start_time
        logger.info(
            f"SAUVEGARDE TERMINÉE! "
            f"Succès: {saved_count}, "
            f"Erreurs: {error_count}, "
            f"Temps: {total_time:.1f}s, "
            f"Vitesse: {saved_count/total_time:.1f} docs/s"
        )
        
        # ✅ VÉRIFICATION FINALE
        final_count = self.ips_col.count_documents({})
        logger.info(f"Total documents dans la base: {final_count}")

    def run(self):
        """Exécute la collecte complète"""
        try:
            start_time = time.time()
            total_iocs = []
            
            for source_name, config in self.sources.items():
                if not config["enabled"]:
                    logger.info(f"Source {source_name} désactivée - Ignorée")
                    continue
                
                data = self.fetch_source(source_name, config)
                if data:
                    parser = config["parser"]
                    iocs = parser(data)
                    total_iocs.extend(iocs)
            
            logger.info(f"Total IOCs collectés: {len(total_iocs)}")
            self.save_iocs(total_iocs)
            
            # ✅ VÉRIFICATION FINALE
            final_count = self.ips_col.count_documents({})
            total_time = time.time() - start_time
            
            logger.info(
                f"COLECTE COMPLÈTE! "
                f"Temps total: {total_time:.1f}s, "
                f"IOCs traités: {len(total_iocs)}, "
                f"Documents en base: {final_count}"
            )
            
        except Exception as e:
            logger.error(f"Erreur critique: {str(e)}", exc_info=True)
            raise

if __name__ == "__main__":
    try:
        collector = ThreatCollector()
        collector.run()
    except KeyboardInterrupt:
        logger.info("Collecteur arrêté manuellement")
        sys.exit(0)
    except Exception as e:
        logger.critical(f"ERREUR: {str(e)}", exc_info=True)
        sys.exit(1)