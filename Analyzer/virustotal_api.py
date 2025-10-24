# virustotal_api.py 
import requests
import base64
import time
import ipaddress 
def check_address(api_key, address):
    
    endpoint = ""
    try:
        ipaddress.ip_address(address)
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{address}"
    except ValueError:
        if "://" in address:
            url_id = base64.urlsafe_b64encode(address.encode()).decode().strip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            endpoint = f"https://www.virustotal.com/api/v3/domains/{address}"
            
    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    try:
        response = requests.get(endpoint, headers=headers)

        if response.status_code == 200:
            json_response = response.json()
            stats = json_response.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            return {"status": "Success", "malicious": malicious, "total": total}
        
        elif response.status_code == 404:
            return {"status": "Not Found", "message": "Non analizzato"}
            
        elif response.status_code == 401:
            return {"status": "Error", "message": "Chiave API non valida"}
            
        elif response.status_code == 429:
            return {"status": "Error", "message": "Limite API superato"}

        else:
            return {"status": "Error", "message": f"Errore HTTP {response.status_code}"}
            
    except requests.RequestException as e:
        return {"status": "Error", "message": f"Errore di rete: {e}"}
