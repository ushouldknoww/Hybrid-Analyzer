# pcap_analyzer_app.py 
import customtkinter as ctk
from tkinter import filedialog, messagebox
import threading
from scapy.all import rdpcap
from scapy.layers.inet import IP
from scapy.layers.dns import DNSQR
from scapy.packet import Raw
import ipaddress
import os
import requests
import time
import re
import webbrowser
import base64
import google.generativeai as genai
import database

class WiresharkAnalyzerApp(ctk.CTk):
    def __init__(self, switch_callback):
        super().__init__()
        self.switch_callback = switch_callback
        self.is_running = True
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.title("Analizzatore PCAP")
        self.iconbitmap("icon.ico")
        self.geometry("1100x750")

        self.pcap_file_path = None
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        back_button = ctk.CTkButton(self, text="← Menu Principale", command=self._go_back_to_menu, width=150, fg_color="transparent", hover_color="#565B5E")
        back_button.grid(row=0, column=0, padx=20, pady=(10, 0), sticky="w")
        
        top_frame = ctk.CTkFrame(self)
        top_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        top_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(top_frame, text="Google AI API Key:").grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.ai_api_key_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci la tua chiave API di Google AI")
        self.ai_api_key_entry.grid(row=0, column=1, padx=10, pady=10, sticky="ew")

        ctk.CTkLabel(top_frame, text="VirusTotal API Key:").grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.vt_api_key_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci la tua chiave API di VirusTotal")
        self.vt_api_key_entry.grid(row=1, column=1, padx=10, pady=10, sticky="ew")
        
        load_frame = ctk.CTkFrame(self, fg_color="transparent")
        load_frame.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        self.load_button = ctk.CTkButton(load_frame, text="Carica File .pcap", command=self.load_pcap)
        self.load_button.pack(side="left")
        self.file_label = ctk.CTkLabel(load_frame, text="Nessun file selezionato", text_color="gray")
        self.file_label.pack(side="left", padx=20)
        
        self.analyze_button = ctk.CTkButton(self, text="Avvia Analisi", command=self.start_analysis_thread, height=40)
        self.analyze_button.grid(row=3, column=0, padx=20, pady=10, sticky="ew")
        
        self.tab_view = ctk.CTkTabview(self)
        self.tab_view.grid(row=4, column=0, padx=20, pady=10, sticky="nsew")
        self.tab_view.add("Report AI")
        self.tab_view.add("Risultati VirusTotal")
        
        self.ai_textbox = ctk.CTkTextbox(self.tab_view.tab("Report AI"), wrap="word", font=("Segoe UI", 14))
        self.ai_textbox.pack(expand=True, fill="both")
        
        self.vt_textbox = ctk.CTkTextbox(self.tab_view.tab("Risultati VirusTotal"), wrap="word", font=("Consolas", 12))
        self.vt_textbox.pack(expand=True, fill="both")
        
        self.status_bar = ctk.CTkLabel(self, text="Pronto.", text_color="gray", anchor="w")
        self.status_bar.grid(row=5, column=0, padx=20, pady=10, sticky="ew")
        
        self.vt_textbox.tag_config("hyperlink", foreground="#64B5F6", underline=True)
        self.vt_textbox.tag_bind("hyperlink", "<Enter>", self._on_enter_hyperlink)
        self.vt_textbox.tag_bind("hyperlink", "<Leave>", self._on_leave_hyperlink)
        self.vt_textbox.tag_bind("hyperlink", "<Button-1>", self._on_click_hyperlink)
        
        self.vt_textbox.bind("<KeyPress>", lambda e: "break")
        self.ai_textbox.bind("<KeyPress>", lambda e: "break")

    def _safe_update_gui(self, callback, *args, **kwargs):
        if self.winfo_exists():
            self.after(0, lambda: callback(*args, **kwargs))

    def _go_back_to_menu(self):
        self.is_running = False
        self.switch_callback("menu")

    def _on_closing(self):
        self.is_running = False
        self.switch_callback("quit")

    def _on_enter_hyperlink(self, event):
        self.vt_textbox.configure(cursor="hand2")

    def _on_leave_hyperlink(self, event):
        self.vt_textbox.configure(cursor="")

    def _on_click_hyperlink(self, event):
        index = self.vt_textbox.index(f"@{event.x},{event.y}")
        ranges = self.vt_textbox.tag_ranges("hyperlink")
        for start, end in zip(ranges[0::2], ranges[1::2]):
            if self.vt_textbox.compare(index, ">=", start) and self.vt_textbox.compare(index, "<", end):
                url = self.vt_textbox.get(start, end)
                webbrowser.open_new_tab(url)
                return

    def _estrai_dati_dal_pcap(self, file_pcap):
        ips, domini, urls = set(), set(), set()
        url_regex = rb'(https?://[^\s/$.?#].[^\s]*)'
        try:
            pacchetti = rdpcap(file_pcap)
            for pacchetto in pacchetti:
                if pacchetto.haslayer(IP):
                    dst_ip_obj = ipaddress.ip_address(pacchetto[IP].dst)
                    if not dst_ip_obj.is_private and not dst_ip_obj.is_loopback:
                        ips.add(str(dst_ip_obj))
                if pacchetto.haslayer(DNSQR):
                    query_name = pacchetto[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                    if query_name: domini.add(query_name)
                if pacchetto.haslayer(Raw):
                    payload = pacchetto[Raw].load
                    found_urls = re.findall(url_regex, payload)
                    for url in found_urls:
                        urls.add(url.decode('utf-8', errors='ignore'))
            return list(ips), list(domini), list(urls)
        except Exception as e:
            self._safe_update_gui(messagebox.showerror, "Errore di Lettura PCAP", f"Impossibile leggere il file .pcap:\n{e}")
            return None, None, None
            
    def _verifica_virustotal(self, risorsa, api_key, tipo='ip'):
        endpoint_map = {
            'ip': f"ip_addresses/{risorsa}",
            'domain': f"domains/{risorsa}",
            'url': f"urls/{base64.urlsafe_b64encode(risorsa.encode()).decode().strip('=')}"
        }
        if tipo not in endpoint_map: return None

        url = f"https://www.virustotal.com/api/v3/{endpoint_map[tipo]}"
        headers = {"x-apikey": api_key}
        try:
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                analisi = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious_count = analisi.get('malicious', 0)
                total_engines = sum(analisi.values())
                
                
                database.add_or_update_scan_result(risorsa, malicious_count, total_engines)

                if malicious_count > 0:
                    link = f"https://www.virustotal.com/gui/{'ip-address' if tipo == 'ip' else tipo}/{risorsa}"
                    display_text = f"[MALEVOLO] Tipo: {tipo.upper()}, Risorsa: {risorsa}, Rilevamenti: {malicious_count}, Link: "
                    return {"display": display_text, "link": link}

            elif response.status_code == 401: return {"error": "Chiave API VirusTotal non valida"}
            elif response.status_code == 429: return {"error": "Limite API VirusTotal superato"}
        except requests.RequestException as e: return {"error": f"Errore di rete VT: {e}"}
        return None

    def load_pcap(self):
        path = filedialog.askopenfilename(title="Seleziona un file Wireshark", filetypes=(("PCAP Files", "*.pcap *.pcapng"), ("Tutti i file", "*.*")))
        if path:
            self.pcap_file_path = path
            self.file_label.configure(text=os.path.basename(path))
            self.status_bar.configure(text="File caricato. Pronto per l'analisi.")

    def start_analysis_thread(self):
        if not self.pcap_file_path or not self.vt_api_key_entry.get() or not self.ai_api_key_entry.get():
            messagebox.showwarning("Dati Mancanti", "Assicurati di aver caricato un file .pcap e inserito entrambe le chiavi API.")
            return
        self.analyze_button.configure(state="disabled", text="Analisi in corso...")
        self.ai_textbox.delete("1.0", "end")
        self.vt_textbox.delete("1.0", "end")
        threading.Thread(target=self.run_hybrid_analysis, daemon=True).start()

    def run_hybrid_analysis(self):
        try:
            self._safe_update_gui(lambda: self.status_bar.configure(text="Fase 1/3: Estrazione dati..."))
            ips, domini, urls = self._estrai_dati_dal_pcap(self.pcap_file_path)
            if ips is None or not self.is_running: return

            vt_thread = threading.Thread(target=self.run_virustotal_scan, args=(ips, domini, urls))
            ai_thread = threading.Thread(target=self.run_ai_analysis, args=(ips, domini, urls))
            
            vt_thread.start()
            ai_thread.start()
            vt_thread.join()
            ai_thread.join()
            
            self._safe_update_gui(lambda: self.status_bar.configure(text="Analisi Ibrida completata."))
        except Exception as e:
            self._safe_update_gui(lambda: self.status_bar.configure(text=f"Errore: {e}"))
        finally:
            self._safe_update_gui(lambda: self.analyze_button.configure(state="normal", text="Avvia Analisi Ibrida"))

    def _insert_hyperlink(self, risultato):
        if self.winfo_exists():
            self.vt_textbox.insert("end", risultato['display'])
            self.vt_textbox.insert("end", risultato['link'], "hyperlink")
            self.vt_textbox.insert("end", "\n")

    def run_virustotal_scan(self, ips, domini, urls):
        vt_key = self.vt_api_key_entry.get()
        self._safe_update_gui(lambda: self.vt_textbox.insert("end", f"--- Avvio Scansione VirusTotal ---\n\n"))
        
        db_results = database.get_all_results()
        db_map = {row[0]: (row[1], row[4]) for row in db_results} 
        tasks = [(ip, 'ip') for ip in ips] + [(d, 'domain') for d in domini] + [(u, 'url') for u in urls]
        found_threats = False
        tasks_to_scan = []

        for risorsa, tipo in tasks:
            if risorsa in db_map:
                malicious_count, whitelisted = db_map[risorsa]
                if whitelisted:
                    testo = f"[WHITELISTED] (DAL DB) Risorsa: {risorsa}"
                    self._safe_update_gui(lambda t=testo: self.vt_textbox.insert("end", t + "\n"))
                elif malicious_count > 0:
                    found_threats = True
                    link = f"https://www.virustotal.com/gui/{'ip-address' if tipo == 'ip' else tipo}/{risorsa}"
                    risultato = {"display": f"[MALEVOLO] (DAL DB) Tipo: {tipo.upper()}, Risorsa: {risorsa}, Rilevamenti: {malicious_count}, Link: ", "link": link}
                    self._safe_update_gui(self._insert_hyperlink, risultato)
            else:
                tasks_to_scan.append((risorsa, tipo))
        
        if tasks_to_scan:
            self._safe_update_gui(lambda: self.vt_textbox.insert("end", f"\n--- Avvio Scansione di {len(tasks_to_scan)} Nuove Risorse ---\n"))
        
        for i, (risorsa, tipo) in enumerate(tasks_to_scan):
            if not self.is_running: return
            self._safe_update_gui(lambda r=risorsa, t=tipo: self.status_bar.configure(text=f"Analisi VT ({i+1}/{len(tasks_to_scan)} - {t.upper()}): {r[:50]}..."))
            
            risultato_api = self._verifica_virustotal(risorsa, vt_key, tipo=tipo)
            
            if risultato_api:
                if "error" in risultato_api:
                    self._safe_update_gui(lambda msg=risultato_api['error']: self.vt_textbox.insert("end", f"[ERRORE VT] {msg}\n"))
                    return
                found_threats = True
                self._safe_update_gui(self._insert_hyperlink, risultato_api)
            
            time.sleep(15.1)

        if not found_threats and self.is_running:
             self._safe_update_gui(lambda: self.vt_textbox.insert("end", "\n[-] Nessuna minaccia trovata da VirusTotal (inclusa cache DB)."))

    def run_ai_analysis(self, ips, domini, urls):
        if not self.is_running: return
        ai_key = self.ai_api_key_entry.get()
        self._safe_update_gui(lambda: self.ai_textbox.insert("end", "--- Interrogazione del modello AI (Gemini)... In attesa di una risposta... ---\n\n"))
        
        prompt = f"""
        **RUOLO:**
        Sei un analista di cybersecurity esperto in indagini forensi, specializzato nell'analisi del traffico di rete di dispositivi mobili.
        **CONTESTO:**
        Ti sto fornendo un riepilogo del traffico di rete estratto da un file Wireshark (.pcap) di un cellulare sospettato di essere spiato.
        **DATI ESTRATTI:**
        *   **Indirizzi IP Unici Contattati:** {', '.join(sorted(ips))}
        *   **Nomi di Dominio Unici Risolti (DNS):** {', '.join(sorted(domini))}
        *   **URL Complete Trovate nel Traffico:** {', '.join(sorted(urls))}
        **COMPITO:**
        Analizza TUTTI i dati forniti (IP, domini e URL) e produci un report forense in formato Markdown e in lingua ITALIANA. Identifica qualsiasi attività potenzialmente malevola o sospetta. Struttura la tua analisi come segue:
        1.  **RIEPILOGO ESECUTIVO:** Valutazione sintetica del livello di minaccia (BASSO, MEDIO, ALTO, CRITICO) e conclusione.
        2.  **INDICATORI DI COMPROMISSIONE (IOCs) NOTI:** Elenca IP, domini o URL che sono noti per essere associati a malware o spyware.
        3.  **ATTIVITÀ SOSPETTE E ANOMALIE:** Elenca elementi che mostrano caratteristiche anomale.
        4.  **RACCOMANDAZIONI OPERATIVE:** Fornisci una lista di azioni da intraprendere e IOCs da bloccare.
        """
        
        max_retries = 3
        for attempt in range(max_retries):
            try:
                genai.configure(api_key=ai_key)
                model = genai.GenerativeModel('gemini-2.5-pro')
                response = model.generate_content(prompt)
                
                self._safe_update_gui(lambda: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", response.text)))
                return
            except Exception as e:
                error_message = str(e)
                if "429" in error_message and "quota" in error_message:
                    wait_time = 60
                    retry_after_match = re.search(r'retry in (\d+\.\d+)s', error_message)
                    if retry_after_match:
                        wait_time = float(retry_after_match.group(1)) + 1
                    if attempt < max_retries - 1:
                        self._safe_update_gui(lambda: self.status_bar.configure(text=f"Limite API raggiunto. Riprovo tra {int(wait_time)} secondi..."))
                        time.sleep(wait_time)
                        continue
                self._safe_update_gui(lambda msg=error_message: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", f"Si è verificato un errore durante l'analisi AI:\n\n{msg}")))
                return
