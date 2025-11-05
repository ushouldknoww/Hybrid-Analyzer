# database.py 
import sqlite3
from datetime import datetime

DB_NAME = 'scan_results.db'

def init_db():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                address TEXT PRIMARY KEY,
                resource_type TEXT NOT NULL,
                malicious_count INTEGER,
                total_engines INTEGER,
                scan_date TEXT,
                whitelisted INTEGER DEFAULT 0 NOT NULL
            )
        ''')
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Errore del database: {e}")

def add_resources_to_queue(resources):
    """Aggiunge una lista di risorse alla tabella, ignorando i duplicati."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.executemany("INSERT OR IGNORE INTO scans (address, resource_type) VALUES (?, ?)", resources)
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Errore nell'aggiunta alla coda: {e}")

def get_pending_scans():
    """Recupera tutte le risorse che non sono ancora state scansionate."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT address, resource_type FROM scans WHERE malicious_count IS NULL AND whitelisted = 0")
        results = cursor.fetchall()
        conn.close()
        return results
    except sqlite3.Error as e:
        print(f"Errore nel recupero della coda: {e}")
        return []

def add_or_update_scan_result(address, malicious_count, total_engines):
    """Aggiorna una risorsa con il risultato della scansione."""
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE scans SET 
                malicious_count = ?,
                total_engines = ?,
                scan_date = ?
            WHERE address = ?
        ''', (malicious_count, total_engines, scan_date, address))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Errore nell'aggiornamento dei risultati: {e}")

def get_all_results():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT address, resource_type, malicious_count, total_engines, scan_date, whitelisted FROM scans")
        results = cursor.fetchall()
        conn.close()
        return results
    except sqlite3.Error as e:
        print(f"Errore nel recupero dei dati: {e}")
        return []

def get_specific_result(address):
    """Recupera il record completo per un singolo indirizzo."""
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans WHERE address = ?", (address,))
        result = cursor.fetchone()
        conn.close()
        return result
    except sqlite3.Error as e:
        print(f"Errore nel recupero del dato specifico: {e}")
        return None
        
def set_whitelist_status(address, status):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("UPDATE scans SET whitelisted = ? WHERE address = ?", (status, address))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Errore nell'aggiornamento della whitelist: {e}")
def is_whitelisted(address):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT whitelisted FROM scans WHERE address = ?", (address,))
        result = cursor.fetchone()
        conn.close()
        return result is not None and result[0] == 1
    except sqlite3.Error as e:
        print(f"Errore nel controllo della whitelist: {e}")
        return False
   
