import logging

logger = logging.getLogger(__name__)

def run_recon(target):
    logger.info("Reconnaissance module started")
    print(f"Target IP : {target}")
    logger.info("Reconnaissance module finished")