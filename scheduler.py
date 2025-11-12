#!/usr/bin/env python3
import time
import logging
from datetime import datetime, timedelta
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.jobstores.memory import MemoryJobStore
from apscheduler.executors.pool import ThreadPoolExecutor
from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_MISSED
from collector import ThreatCollector
from dotenv import load_dotenv
import os

load_dotenv()

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('scheduler.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("ThreatScheduler")

class ThreatScheduler:
    def __init__(self):
        # Configuration du scheduler
        jobstores = {
            'default': MemoryJobStore()
        }
        executors = {
            'default': ThreadPoolExecutor(3)  # Réduit à 3 threads
        }
        job_defaults = {
            'coalesce': True,
            'max_instances': 2,
            'misfire_grace_time': 600  # 10 minutes de grâce
        }

        self.scheduler = BackgroundScheduler(
            jobstores=jobstores,
            executors=executors,
            job_defaults=job_defaults,
            timezone="UTC"
        )
        
        # Initialisation des composants
        self.collector = ThreatCollector()
        
        # Statistiques
        self.collector_runs = 0
        self.last_run_time = None
        
        # Configuration des intervalles
        self.intervals = {
            "collector": int(os.getenv("COLLECTOR_INTERVAL", "1800")),  # 30 min
            "cleanup": int(os.getenv("CLEANUP_INTERVAL", "86400"))      # 24h
        }
        
        # Setup des listeners d'événements
        self._setup_event_listeners()

    def _setup_event_listeners(self):
        """Configure les listeners d'événements"""
        def error_listener(event):
            if event.exception:
                logger.error(
                    f"Erreur job {event.job_id}: {str(event.exception)}",
                    exc_info=event.exception
                )
            else:
                logger.warning(f"Job manqué: {event.job_id}")

        self.scheduler.add_listener(
            error_listener,
            EVENT_JOB_ERROR | EVENT_JOB_MISSED
        )

    def run_collector(self):
        """Exécute le collector avec gestion d'erreurs"""
        self.collector_runs += 1
        logger.info(f"Début exécution collector (Run #{self.collector_runs})")
        
        try:
            start_time = time.time()
            self.collector.run()
            duration = time.time() - start_time
            
            self.last_run_time = datetime.utcnow()
            logger.info(f"Collector terminé en {duration:.2f}s")
            
            # Log des statistiques
            stats = self._get_collection_stats()
            logger.info(f"Statistiques: {stats}")
            
        except Exception as e:
            logger.error(f"Erreur critique dans collector: {str(e)}", exc_info=True)
            # Backoff exponentiel en cas d'échec
            delay_minutes = min(60, 5 * (2 ** (self.collector_runs % 5)))
            retry_time = datetime.utcnow() + timedelta(minutes=delay_minutes)
            logger.warning(f"Nouvelle tentative dans {delay_minutes} minutes")
            return retry_time

    def cleanup_old_data(self):
        """Nettoyage des données anciennes"""
        try:
            logger.info("Début nettoyage des données anciennes...")
            
            # Supprime les données de plus de 30 jours
            cutoff_date = datetime.utcnow() - timedelta(days=30)
            
            result = self.collector.ips_col.delete_many({
                "timestamp": {"$lt": cutoff_date}
            })
            
            logger.info(f"Nettoyage terminé: {result.deleted_count} documents supprimés")
            
        except Exception as e:
            logger.error(f"Erreur lors du nettoyage: {str(e)}", exc_info=True)

    def _get_collection_stats(self):
        """Récupère les statistiques de la collection"""
        try:
            stats = {
                "total_ips": self.collector.ips_col.count_documents({}),
                "sources": list(self.collector.ips_col.aggregate([
                    {"$group": {"_id": "$source", "count": {"$sum": 1}}},
                    {"$sort": {"count": -1}}
                ])),
                "threat_levels": list(self.collector.ips_col.aggregate([
                    {"$bucket": {
                        "groupBy": "$threat_score",
                        "boundaries": [0, 50, 70, 85, 95, 100],
                        "default": "unknown",
                        "output": {"count": {"$sum": 1}}
                    }}
                ]))
            }
            return stats
        except Exception as e:
            logger.error(f"Erreur récupération stats: {str(e)}")
            return {"error": str(e)}

    def start(self):
        """Démarre le planning des tâches"""
        try:
            # Planification des jobs
            
            # Job principal: Collector
            self.scheduler.add_job(
                self.run_collector,
                'interval',
                minutes=self.intervals["collector"],
                id='collector_job',
                next_run_time=datetime.utcnow() + timedelta(seconds=10),
                replace_existing=True
            )
            
            # Job de nettoyage (quotidien)
            self.scheduler.add_job(
                self.cleanup_old_data,
                'interval',
                hours=24,
                id='cleanup_job',
                next_run_time=datetime.utcnow() + timedelta(hours=24),
                replace_existing=True
            )
            
            # Job de monitoring santé
            self.scheduler.add_job(
                self.monitor_health,
                'interval',
                minutes=5,
                id='health_check_job',
                next_run_time=datetime.utcnow() + timedelta(minutes=1),
                replace_existing=True
            )
            
            # Démarrer le scheduler
            self.scheduler.start()
            logger.info("Scheduler démarré avec succès")
            
            # Log des planifications
            for job in self.scheduler.get_jobs():
                logger.info(f"Job planifié: {job.id} - Prochaine exécution: {job.next_run_time}")
            
            # Boucle de maintien principale
            self._main_loop()
                
        except (KeyboardInterrupt, SystemExit):
            self.shutdown()
        except Exception as e:
            logger.critical(f"Erreur du scheduler: {str(e)}", exc_info=True)
            self.shutdown()
            raise

    def monitor_health(self):
        """Surveillance de la santé du système"""
        try:
            health_status = {
                "scheduler_running": self.scheduler.running,
                "collector_runs": self.collector_runs,
                "last_run": self.last_run_time,
                "next_collector_run": self.scheduler.get_job('collector_job').next_run_time,
                "job_count": len(self.scheduler.get_jobs())
            }
            
            logger.debug(f"Statut santé: {health_status}")
            
            # Vérification de la connexion MongoDB
            self.collector.client.admin.command('ping')
            logger.debug("✅ MongoDB connecté")
            
        except Exception as e:
            logger.error(f"Erreur santé: {str(e)}")

    def _main_loop(self):
        """Boucle principale de maintien"""
        try:
            while True:
                time.sleep(10)
                
                # Log périodique de l'état
                if int(time.time()) % 300 == 0:  # Toutes les 5 minutes
                    self._log_status()
                    
        except KeyboardInterrupt:
            logger.info("Interruption clavier reçue")
            self.shutdown()
        except Exception as e:
            logger.critical(f"Erreur boucle principale: {str(e)}")
            self.shutdown()
            raise

    def _log_status(self):
        """Journalisation périodique du statut"""
        status = {
            "uptime": time.time() - self.start_time if hasattr(self, 'start_time') else 0,
            "collector_runs": self.collector_runs,
            "active_jobs": len(self.scheduler.get_jobs()),
            "next_run": self.scheduler.get_job('collector_job').next_run_time
        }
        logger.info(f"Statut système: {status}")

    def shutdown(self):
        """Arrêt propre du scheduler"""
        logger.info("Arrêt du scheduler en cours...")
        try:
            if hasattr(self, 'scheduler') and self.scheduler.running:
                self.scheduler.shutdown(wait=True)
                logger.info("Scheduler arrêté avec succès")
            
            # Fermeture propre des connexions
            if hasattr(self, 'collector'):
                self.collector.client.close()
                logger.info("Connexions MongoDB fermées")
                
        except Exception as e:
            logger.error(f"Erreur lors de l'arrêt: {str(e)}")
        finally:
            logger.info("Arrêt complet terminé")

if __name__ == "__main__":
    try:
        scheduler = ThreatScheduler()
        scheduler.start_time = time.time()
        scheduler.start()
    except Exception as e:
        logger.critical(f"Crash du système: {str(e)}", exc_info=True)
        raise