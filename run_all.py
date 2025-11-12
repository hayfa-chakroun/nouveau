#!/usr/bin/env python3
import subprocess
import time
import signal
import sys
import logging
import psutil
from typing import List, Dict
from dotenv import load_dotenv
import os

load_dotenv()

# Configuration
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format='%(asctime)s.%(msecs)03d - %(name)s - %(levelname)s - %(message)s',
    datefmt='%H:%M:%S',
    handlers=[
        logging.FileHandler('threat_monitor.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("ThreatMonitor")

class ProcessManager:
    def __init__(self):
        self.processes: List[Dict] = []
        self.shutdown_requested = False
        
        # Configuration simplifiée (sans worker)
        self.services = {
            "collector": {
                "command": ["python", "collector.py"],
                "interval": int(os.getenv("COLLECTOR_INTERVAL", "1800")),  # 30 min
                "min_runtime": 60,
                "last_start": 0,
                "required": True
            },
          
            
        }

        # Gestion des signaux
        signal.signal(signal.SIGINT, self.graceful_shutdown)
        signal.signal(signal.SIGTERM, self.graceful_shutdown)

    def start_service(self, name: str) -> bool:
        """Démarre un service"""
        service = self.services[name]
        current_time = time.time()
        
        if current_time - service["last_start"] < service["interval"]:
            return False

        try:
            logger.info(f"Démarrage {name}...")
            proc = subprocess.Popen(
                service["command"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            
            self.processes.append({
                "name": name,
                "process": proc,
                "start_time": current_time
            })
            service["last_start"] = current_time
            logger.info(f"{name} démarré (PID: {proc.pid})")
            return True
            
        except Exception as e:
            logger.error(f"Échec démarrage {name}: {str(e)}", exc_info=True)
            return False

    def check_services(self):
        """Vérifie l'état des services"""
        current_time = time.time()
        
        for proc_info in self.processes[:]:
            proc = proc_info["process"]
            retcode = proc.poll()
            
            if retcode is not None:  # Processus terminé
                stdout, stderr = proc.communicate()
                logger.info(
                    f"{proc_info['name']} terminé (code: {retcode})"
                )
                self.processes.remove(proc_info)
                
                # Redémarrage si nécessaire
                if not self.shutdown_requested:
                    self.start_service(proc_info["name"])

    def monitor(self):
        """Boucle principale de surveillance"""
        logger.info("Début du monitoring...")
        
        # Démarrage initial
        for service in self.services:
            if self.services[service]["required"]:
                self.start_service(service)
        
        while not self.shutdown_requested:
            try:
                self.check_services()
                time.sleep(10)
                
            except Exception as e:
                logger.critical(f"ERREUR MONITORING: {str(e)}", exc_info=True)
                time.sleep(30)

    def graceful_shutdown(self, signum=None, frame=None):
        """Arrêt propre du système"""
        if self.shutdown_requested:
            return
            
        self.shutdown_requested = True
        logger.info("\nSignal d'arrêt reçu. Arrêt en cours...")
        
        for proc_info in self.processes:
            try:
                logger.info(f"Arrêt de {proc_info['name']} (PID: {proc_info['process'].pid})...")
                proc_info["process"].terminate()
                proc_info["process"].wait(timeout=10)
            except Exception as e:
                logger.error(f"Erreur arrêt {proc_info['name']}: {str(e)}")
        
        logger.info("Arrêt complet du système")
        sys.exit(0)

if __name__ == "__main__":
    manager = ProcessManager()
    
    try:
        manager.monitor()
    except KeyboardInterrupt:
        manager.graceful_shutdown()
    except Exception as e:
        logger.critical(f"ERREUR CATASTROPHIQUE: {str(e)}", exc_info=True)
        manager.graceful_shutdown()
        sys.exit(1)