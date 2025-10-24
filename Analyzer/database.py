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
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                address TEXT NOT NULL UNIQUE,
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

def add_or_update_scan_result(address, malicious_count, total_engines):
   
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scans (address, malicious_count, total_engines, scan_date)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                malicious_count = excluded.malicious_count,
                total_engines = excluded.total_engines,
                scan_date = excluded.scan_date
        ''', (address, malicious_count, total_engines, scan_date))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Errore nell'inserimento dei dati: {e}")

def get_all_results():
   
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT address, malicious_count, total_engines, scan_date, whitelisted FROM scans ORDER BY scan_date DESC")
        results = cursor.fetchall()
        conn.close()
        return results
    except sqlite3.Error as e:
        print(f"Errore nel recupero dei dati: {e}")
        return []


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

   
