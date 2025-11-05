# pcap_analyzer_app.py 
import customtkinter as ctk
from tkinter import filedialog, messagebox
import threading
from scapy.all import IP, DNSQR, TCP, UDP, PcapReader, Raw
from scapy.error import Scapy_Exception
import ipaddress
import os
import requests
import time
import re
import webbrowser
import base64
import openai
import database

COMMON_PORTS = {
    20: "FTP (Data)", 21: "FTP (Control)", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1521: "Oracle DB", 3306: "MySQL DB",
    3389: "RDP", 5432: "PostgreSQL DB", 5900: "VNC", 8080: "HTTP Proxy"
}

ctk.set_appearance_mode("Dark")

class WiresharkAnalyzerApp(ctk.CTk):
    def __init__(self, switch_callback=None):
        super().__init__()
        self.switch_callback = switch_callback
        
        database.init_db()

        self.is_running = True
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.title("Analizzatore PCAP")
        self.geometry("1100x750")

        self.pcap_file_path = None
        self.current_file_resources = set()
        self.flow_records = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        back_button = ctk.CTkButton(self, text="← Menu Principale", command=self._go_back_to_menu, width=150, fg_color="transparent", hover_color="#565B5E", font=("", 14))
        back_button.grid(row=0, column=0, padx=20, pady=(10, 0), sticky="w")
        
        top_frame = ctk.CTkFrame(self)
        top_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        top_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(top_frame, text="OpenAI API Key:", font=("", 14)).grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.ai_api_key_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci la tua chiave API di OpenAI (es. sk-...)", font=("", 14))
        self.ai_api_key_entry.grid(row=0, column=1, padx=10, pady=10, sticky="ew")

        ctk.CTkLabel(top_frame, text="VirusTotal API Key:", font=("", 14)).grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.vt_api_key_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci la tua chiave API di VirusTotal", font=("", 14))
        self.vt_api_key_entry.grid(row=1, column=1, padx=10, pady=10, sticky="ew")
        
        load_frame = ctk.CTkFrame(self, fg_color="transparent")
        load_frame.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        self.load_button = ctk.CTkButton(load_frame, text="Carica File", command=self.load_pcap, font=("", 14))
        self.load_button.pack(side="left")
        self.file_label = ctk.CTkLabel(load_frame, text="Nessun file selezionato", text_color="gray", font=("", 14))
        self.file_label.pack(side="left", padx=20)
        
        analyze_frame = ctk.CTkFrame(self, fg_color="transparent")
        analyze_frame.grid(row=3, column=0, padx=20, pady=10, sticky="ew")
        analyze_frame.grid_columnconfigure((0,1), weight=1)

        self.prepare_button = ctk.CTkButton(analyze_frame, text="Carica e Prepara Analisi", command=self.prepare_analysis_thread, height=40, font=("", 14))
        self.prepare_button.grid(row=0, column=0, padx=(0,10), sticky="ew")

        self.scan_button = ctk.CTkButton(analyze_frame, text="Avvia/Riprendi Scansione VT", command=self.start_vt_scan_thread, height=40, font=("", 14))
        self.scan_button.grid(row=0, column=1, padx=(10,0), sticky="ew")
        
        self.tab_view = ctk.CTkTabview(self)
        self.tab_view.grid(row=4, column=0, padx=20, pady=10, sticky="nsew")
        self.tab_view.add("Report AI")
        self.tab_view.add("Risultati VirusTotal")
        
        self.ai_textbox = ctk.CTkTextbox(self.tab_view.tab("Report AI"), wrap="word", font=("Segoe UI", 18))
        self.ai_textbox.pack(expand=True, fill="both")
        
        self.vt_textbox = ctk.CTkTextbox(self.tab_view.tab("Risultati VirusTotal"), wrap="word", font=("Consolas", 16))
        self.vt_textbox.pack(expand=True, fill="both")
        
        self.status_bar = ctk.CTkLabel(self, text="Pronto.", text_color="gray", anchor="w", font=("", 14))
        self.status_bar.grid(row=5, column=0, padx=20, pady=10, sticky="ew")
        
        self.vt_textbox.tag_config("hyperlink", foreground="#64B5F6", underline=True)
        self.vt_textbox.tag_bind("hyperlink", "<Enter>", self._on_enter_hyperlink)
        self.vt_textbox.tag_bind("hyperlink", "<Leave>", self._on_leave_hyperlink)
        self.vt_textbox.tag_bind("hyperlink", "<Button-1>", self._on_click_hyperlink)
        self.vt_textbox.bind("<Double-1>", self.show_details_window)
        
        self.ai_textbox.bind("<KeyPress>", lambda e: "break")

    def _safe_update_gui(self, callback, *args, **kwargs):
        if self.is_running and self.winfo_exists():
            try:
                self.after(0, lambda: callback(*args, **kwargs))
            except Exception:
                pass

    def _go_back_to_menu(self):
        self.is_running = False
        self.destroy()
        import main_launcher
        app = main_launcher.MainMenu()
        app.mainloop()

    def _on_closing(self):
        self.is_running = False
        self.destroy()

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

    def show_details_window(self, event):
        try:
            line_start = self.vt_textbox.index(f"@{event.x},{event.y} linestart")
            line_end = self.vt_textbox.index(f"@{event.x},{event.y} lineend")
            line_content = self.vt_textbox.get(line_start, line_end)
            match = re.search(r'Risorsa: ([\w\.-]+)', line_content)
            if not match: return
            selected_resource = match.group(1)
        except Exception:
            return

        details_win = ctk.CTkToplevel(self)
        details_win.title(f"Dettagli per {selected_resource}")
        details_win.geometry("700x600")
        details_win.transient(self)
        details_win.grab_set()

        title_label = ctk.CTkLabel(details_win, text=f"Gestione per: {selected_resource}", font=ctk.CTkFont(size=22, weight="bold"))
        title_label.pack(pady=10, padx=20)
        
        actions_frame = ctk.CTkFrame(details_win, fg_color="transparent")
        actions_frame.pack(pady=10, padx=20, fill="x")
        
        whitelist_var = ctk.IntVar()
        def _toggle_whitelist_status():
            new_status_int = whitelist_var.get()
            database.set_whitelist_status(selected_resource, new_status_int)
            self.status_bar.configure(text=f"Stato whitelist per {selected_resource} aggiornato.")
            self.refresh_vt_display()

        if database.is_whitelisted(selected_resource):
            whitelist_var.set(1)
        else:
            whitelist_var.set(0)
            
        whitelist_check = ctk.CTkCheckBox(
            actions_frame, text="Aggiungi alla Whitelist", variable=whitelist_var,
            command=_toggle_whitelist_status, font=ctk.CTkFont(size=18)
        )
        whitelist_check.pack(side="left")

        graph_button = ctk.CTkButton(
            actions_frame, text="Vai al Grafico VT", command=lambda: webbrowser.open_new_tab(f"https://www.virustotal.com/graph/{selected_resource}"),
            fg_color="#1D8348", hover_color="#239B56", font=("", 14)
        )
        graph_button.pack(side="right")

        flows_label = ctk.CTkLabel(details_win, text="Coinvolgimenti nel File PCAP Caricato", font=ctk.CTkFont(size=18))
        flows_label.pack(pady=(10,0), padx=20)
        
        textbox = ctk.CTkTextbox(details_win, wrap="word", font=("Consolas", 16))
        textbox.pack(pady=10, padx=20, expand=True, fill="both")
        
        relevant_flows = [flow for flow in self.flow_records if flow["source_ip"] == selected_resource or flow["dest_ip"] == selected_resource]
        if not relevant_flows:
            textbox.insert("end", "Nessun coinvolgimento trovato per questo IP nel file.")
        else:
            textbox.insert("end", f"L'indirizzo {selected_resource} è stato coinvolto nei seguenti flussi:\n\n")
            for flow in relevant_flows:
                other_ip = flow["dest_ip"] if flow["source_ip"] == selected_resource else flow["source_ip"]
                role = "SORGENTE" if flow["source_ip"] == selected_resource else "DESTINAZIONE"
                ports_list = sorted(list(flow["ports"]))
                textbox.insert("end", f"----------------------------------------\n")
                textbox.insert("end", f"Ruolo: {role}\n")
                textbox.insert("end", f"Controparte: {other_ip}\n")
                if ports_list:
                    textbox.insert("end", f"Porte associate al flusso: {', '.join(map(str, ports_list))}\n")

        textbox.configure(state="disabled")

    def _estrai_dati_dal_pcap(self, file_pcap):
        ips, domini, urls, flows = set(), set(), set(), []
        url_regex = rb'(https?://[^\s/$.?#].[^\s]*)'
        packet_count = 0
        update_interval = 1000
        try:
            with PcapReader(file_pcap) as pcap_reader:
                for pacchetto in pcap_reader:
                    packet_count += 1
                    if packet_count % update_interval == 0:
                        self._safe_update_gui(lambda count=packet_count: self.status_bar.configure(text=f"Estrazione dati... Analizzati {count} pacchetti..."))
                    if not self.is_running: return None, None, None, None
                    if pacchetto.haslayer(IP):
                        src_ip, dst_ip = pacchetto[IP].src, pacchetto[IP].dst
                        if not ipaddress.ip_address(src_ip).is_private and not ipaddress.ip_address(src_ip).is_loopback:
                            ips.add(src_ip)
                        if not ipaddress.ip_address(dst_ip).is_private and not ipaddress.ip_address(dst_ip).is_loopback:
                            ips.add(dst_ip)
                        ports = set()
                        if pacchetto.haslayer(TCP):
                            ports.add(pacchetto[TCP].sport); ports.add(pacchetto[TCP].dport)
                        elif pacchetto.haslayer(UDP):
                            ports.add(pacchetto[UDP].sport); ports.add(pacchetto[UDP].dport)
                        flows.append({"source_ip": src_ip, "dest_ip": dst_ip, "ports": ports})
                    if pacchetto.haslayer(DNSQR):
                        query_name = pacchetto[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        if query_name: domini.add(query_name)
                    if pacchetto.haslayer(Raw):
                        payload = pacchetto[Raw].load
                        found_urls = re.findall(url_regex, payload)
                        for url in found_urls: urls.add(url.decode('utf-8', errors='ignore'))
            return list(ips), list(domini), list(urls), flows
        except Scapy_Exception as e:
            self._safe_update_gui(messagebox.showerror, "Errore di Lettura PCAP", f"File .pcap corrotto o non valido:\n{e}")
            return None, None, None, None
        except Exception as e:
            self._safe_update_gui(messagebox.showerror, "Errore Imprevisto", f"Si è verificato un errore durante l'estrazione:\n{e}")
            return None, None, None, None
            
    def _verifica_virustotal(self, risorsa, api_key, tipo='ip'):
        endpoint_map = {'ip': f"ip_addresses/{risorsa}", 'domain': f"domains/{risorsa}", 'url': f"urls/{base64.urlsafe_b64encode(risorsa.encode()).decode().strip('=')}"}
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
                    return {
                        "found": True, "resource": risorsa, "type": tipo,
                        "malicious": malicious_count, "total": total_engines, "link": link
                    }
            elif response.status_code == 401: return {"error": "Chiave API VirusTotal non valida"}
            elif response.status_code == 429: return {"error": "Limite API VirusTotal superato"}
        except requests.RequestException as e: return {"error": f"Errore di rete VT: {e}"}
        return None

    def load_pcap(self):
        try:
            path = filedialog.askopenfilename(title="Seleziona un file Wireshark", filetypes=(("PCAP Files", "*.pcap *.pcapng"), ("Tutti i file", "*.*")))
        except Exception:
            path = filedialog.askopenfilename(title="Seleziona un file Wireshark")
            
        if path:
            self.pcap_file_path = path
            self.file_label.configure(text=os.path.basename(path))
            self.status_bar.configure(text="File caricato. Pronto per la preparazione.")

    def prepare_analysis_thread(self):
        if not self.pcap_file_path:
            messagebox.showwarning("File Mancante", "Per favore, carica un file .pcap.")
            return
            
        self.flow_records = []
        self.current_file_resources = set()
        
        self.prepare_button.configure(state="disabled", text="Preparazione in corso...")
        self.scan_button.configure(state="disabled")
        self.ai_textbox.delete("1.0", "end")
        self.vt_textbox.delete("1.0", "end")
        threading.Thread(target=self.run_preparation, daemon=True).start()

    def run_preparation(self):
        self._safe_update_gui(lambda: self.status_bar.configure(text="Estrazione dati..."))
        ips, domini, urls, flows = self._estrai_dati_dal_pcap(self.pcap_file_path)
        if ips is None:
            self._safe_update_gui(lambda: self.prepare_button.configure(state="normal", text="Carica e Prepara Analisi"))
            return
            
        self.flow_records = flows
        self.current_file_resources = set([(ip, 'ip') for ip in ips] + [(d, 'domain') for d in domini] + [(u, 'url') for u in urls])

        if self.current_file_resources:
            database.add_resources_to_queue(list(self.current_file_resources))

        ai_thread = None
        if self.ai_api_key_entry.get():
            ai_thread = threading.Thread(target=self.run_ai_analysis, args=(ips, domini, urls))
            ai_thread.start()
        
        if self.is_running:
            if ai_thread: ai_thread.join()
            self._safe_update_gui(lambda: self.status_bar.configure(text="Preparazione completata. Pronto per la scansione VT."))
            self._safe_update_gui(lambda: self.prepare_button.configure(state="normal", text="Carica e Prepara Analisi"))
            self._safe_update_gui(lambda: self.scan_button.configure(state="normal"))

    def refresh_vt_display(self):
        if not self.is_running: return
        self._safe_update_gui(lambda: self.vt_textbox.configure(state="normal"))
        self._safe_update_gui(lambda: self.vt_textbox.delete("1.0", "end"))
        
        all_db_results = database.get_all_results()
        db_map = {row[0]: row for row in all_db_results}
        
        report_lines = []
        
        for risorsa, tipo in self.current_file_resources:
            if risorsa in db_map:
                db_row = db_map[risorsa]
                malicious = db_row[2]

                if malicious is not None and malicious > 0:
                    report_lines.append(db_row)

        if not report_lines:
            self._safe_update_gui(lambda: self.vt_textbox.insert("end", "\n[-] Nessuna minaccia rilevata per questo file al momento."))
        else:
            self._safe_update_gui(lambda: self.vt_textbox.insert("end", "--- RILEVAMENTI MALEVOLI CONFERMATI PER QUESTO FILE ---\n(Doppio clic su una riga per gestirla)\n\n"))
            for row in sorted(report_lines, key=lambda x: x[0]):
                address, res_type, malicious, total, _, whitelisted = row
                
                status_text = "(DAL DB)"
                if whitelisted:
                    status_text = "(DAL DB - WHITELISTED)"

                link = f"https://www.virustotal.com/gui/{'ip-address' if res_type == 'ip' else res_type}/{address}"
                risultato = {
                    "display": f"[{status_text}] Tipo: {res_type.upper():<6} | Rilevamenti: {malicious}/{total:<3} | Risorsa: {address} | Link: ",
                    "link": link
                }
                self._safe_update_gui(self._insert_hyperlink, risultato)

        self._safe_update_gui(lambda: self.vt_textbox.configure(state="disabled"))

    def start_vt_scan_thread(self):
        if not self.vt_api_key_entry.get():
            messagebox.showwarning("API Key Mancante", "Inserisci la chiave API di VirusTotal.")
            return
        if not self.current_file_resources:
            messagebox.showwarning("Nessun File Preparato", "Per favore, prima 'Carica e Prepara Analisi'.")
            return

        self.scan_button.configure(state="disabled", text="Scansione in corso...")
        self.prepare_button.configure(state="disabled")
        threading.Thread(target=self.run_virustotal_scan, daemon=True).start()

    def run_virustotal_scan(self):
        vt_key = self.vt_api_key_entry.get()
        
        self.refresh_vt_display()

        tasks_to_scan = database.get_pending_scans()
        tasks_to_scan_for_this_file = [task for task in tasks_to_scan if (task[0], task[1]) in self.current_file_resources]

        if not tasks_to_scan_for_this_file:
            self._safe_update_gui(lambda: self.status_bar.configure(text="Nessuna nuova risorsa da scansionare per questo file."))
        
        header_added_for_new_scans = False

        for i, (risorsa, tipo) in enumerate(tasks_to_scan_for_this_file):
            if not self.is_running: break
            
            self._safe_update_gui(lambda r=risorsa, t=tipo: self.status_bar.configure(text=f"Scansione ({i+1}/{len(tasks_to_scan_for_this_file)} - {t.upper()}): {r[:50]}..."))
            
            risultato_api = self._verifica_virustotal(risorsa, vt_key, tipo=tipo)
            
            if risultato_api and risultato_api.get("found"):
                if not header_added_for_new_scans:
                    current_content = self.vt_textbox.get("1.0", "end-1c")
                    if "Nessuna minaccia rilevata" in current_content:
                        self.refresh_vt_display()
                    header_added_for_new_scans = True

                malicious = risultato_api['malicious']
                total = risultato_api['total']
                address = risultato_api['resource']
                res_type = risultato_api['type']
                link = risultato_api['link']
                
                risultato_da_inserire = {
                    "display": f"Tipo: {res_type.upper():<6} | Rilevamenti: {malicious}/{total:<3} | Risorsa: {address} | Link: ",
                    "link": link
                }
                self._safe_update_gui(self._insert_hyperlink, risultato_da_inserire)

            if risultato_api and "error" in risultato_api:
                self._safe_update_gui(lambda msg=risultato_api['error']: self.status_bar.configure(text=f"Errore: {msg}. Scansione in pausa."))
                break
            
            time.sleep(15.1)
        
        if self.is_running:
            self._safe_update_gui(lambda: self.status_bar.configure(text="Scansione VT completata o in pausa."))
            self._safe_update_gui(lambda: self.scan_button.configure(state="normal", text="Avvia/Riprendi Scansione VT"))
            self._safe_update_gui(lambda: self.prepare_button.configure(state="normal"))

    def _insert_hyperlink(self, risultato):
        if self.winfo_exists():
            self.vt_textbox.configure(state="normal")
            self.vt_textbox.insert("end", risultato['display'])
            self.vt_textbox.insert("end", risultato['link'], "hyperlink")
            self.vt_textbox.insert("end", "\n")
            self.vt_textbox.configure(state="disabled")

    def run_ai_analysis(self, ips, domini, urls):
        if not self.is_running: return
        
        ai_key = self.ai_api_key_entry.get()
        if not ai_key:
            self._safe_update_gui(lambda: self.ai_textbox.insert("end", "Chiave API di OpenAI non inserita."))
            return
            
        self._safe_update_gui(lambda: (self.ai_textbox.delete("1.0", "end"), 
                                     self.ai_textbox.insert("end", "--- Interrogazione del modello AI (ChatGPT)... In attesa di una risposta... ---\n\n")))

        system_prompt = "Sei un analista di cybersecurity esperto in indagini forensi di rete. Il tuo compito è analizzare i dati forniti e produrre un report chiaro, conciso e in lingua italiana, formattato in Markdown."
        
        user_prompt = f"""
        **CONTESTO:**
        Analisi del traffico di rete estratto da un file PCAP, potenzialmente proveniente da un dispositivo mobile sospettato di essere compromesso.

        **DATI ESTRATTI:**
        *   **Indirizzi IP Unici (pubblici) Contattati:** {', '.join(sorted(ips)) if ips else 'Nessuno'}
        *   **Nomi di Dominio Unici Risolti (DNS):** {', '.join(sorted(domini)) if domini else 'Nessuno'}
        *   **URL Complete Trovate nel Traffico:** {', '.join(sorted(urls)) if urls else 'Nessuna'}

        **COMPITO:**
        Analizza i dati forniti e produci un report forense. Identifica eventuali indicatori di compromissione (IoC), traffico sospetto, connessioni a domini noti per malware o spyware, e fornisci una valutazione complessiva del livello di rischio.
        """

        try:
            client = openai.OpenAI(api_key=ai_key)
            
            response = client.chat.completions.create(
                model="gpt-5-nano",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ]
            )
            
            report_text = response.choices[0].message.content
            self._safe_update_gui(lambda: (self.ai_textbox.delete("1.0", "end"), 
                                         self.ai_textbox.insert("end", report_text)))

        except openai.AuthenticationError:
            error_message = "Errore di Autenticazione: La chiave API di OpenAI non è valida o è scaduta."
            self._safe_update_gui(lambda msg=error_message: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", msg)))
        except openai.RateLimitError:
            error_message = "Errore di Limite Richieste: Hai superato la quota disponibile per la tua chiave API."
            self._safe_update_gui(lambda msg=error_message: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", msg)))
        except openai.APIConnectionError as e:
            error_message = f"Errore di Connessione: Impossibile connettersi ai server di OpenAI. Dettagli: {e}"
            self._safe_update_gui(lambda msg=error_message: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", msg)))
        except Exception as e:
            error_message = f"Si è verificato un errore imprevisto durante l'analisi AI:\n\n{e}"
            self._safe_update_gui(lambda msg=error_message: (self.ai_textbox.delete("1.0", "end"), self.ai_textbox.insert("end", msg)))
