# ip_analyzer_app.py
import customtkinter as ctk
from tkinter import filedialog, messagebox, ttk
import threading
import time
import re
import ipaddress
import webbrowser
import database
import virustotal_api

API_DELAY = 16 

COMMON_PORTS = {
    20: "FTP (Data)", 21: "FTP (Control)", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 993: "IMAPS", 995: "POP3S", 1521: "Oracle DB", 3306: "MySQL DB",
    3389: "RDP", 5432: "PostgreSQL DB", 5900: "VNC", 8080: "HTTP Proxy"
}

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class VirusTotalApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        database.init_db()

        self.is_running = True
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.title("Analizzatore IP")
        self.geometry("1000x700")

        self.flow_records = []
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        back_button = ctk.CTkButton(
            self, text="← Menu Principale", command=self._go_back_to_menu,
            width=150, fg_color="transparent", hover_color="#565B5E", font=("", 14)
        )
        back_button.grid(row=0, column=0, padx=20, pady=(10, 0), sticky="w")

        api_frame = ctk.CTkFrame(self, corner_radius=10)
        api_frame.grid(row=1, column=0, padx=20, pady=(10, 10), sticky="ew")
        api_frame.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(api_frame, text="Chiave API VirusTotal:", font=("", 14)).grid(row=0, column=0, padx=20, pady=10)
        self.api_key_entry = ctk.CTkEntry(api_frame, placeholder_text="Inserisci la tua chiave API qui...", font=("", 14))
        self.api_key_entry.grid(row=0, column=1, padx=20, pady=10, sticky="ew")

        controls_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        controls_frame.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        
        self.load_button = ctk.CTkButton(controls_frame, text="Carica File", command=self.load_csv, corner_radius=8, font=("", 14))
        self.load_button.pack(side="left")

        self.clear_button = ctk.CTkButton(controls_frame, text="Pulisci Tabella", command=self.clear_all_data, corner_radius=8, fg_color="#c0392b", hover_color="#e74c3c", font=("", 14))
        self.clear_button.pack(side="left", padx=10)

        tree_frame = ctk.CTkFrame(self, corner_radius=10)
        tree_frame.grid(row=3, column=0, padx=20, pady=10, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview", background="#2a2d2e", foreground="white", rowheight=35, fieldbackground="#343638", bordercolor="#343638", borderwidth=0, font=('Segoe UI', 16))
        style.map('Treeview', background=[('selected', '#22559b')])
        style.configure("Treeview.Heading", background="#565b5e", foreground="white", relief="flat", font=('Segoe UI', 16, 'bold'))
        style.map("Treeview.Heading", background=[('active', '#3484F0')])
        style.configure("blue.Vertical.TScrollbar", gripcolor="#3473B4", background="#565b5e", troughcolor="#2a2d2e", bordercolor="#2a2d2e", arrowcolor="white")
        style.map("blue.Vertical.TScrollbar", background=[("active", "#3B8ED0")])

        self.tree = ttk.Treeview(tree_frame, columns=("address", "malicious", "total", "status"), show="headings")
        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview, style="blue.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=10)
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(0, 10), pady=10)
        
        self.tree.heading("address", text="Indirizzo IP/Dominio Unico")
        self.tree.heading("malicious", text="Rilevamenti Dannosi")
        self.tree.heading("total", text="Motori Totali")
        self.tree.heading("status", text="Stato")
        self.tree.column("address", width=350)
        self.tree.column("malicious", anchor="center", width=180)
        self.tree.column("total", anchor="center", width=180)
        self.tree.column("status", anchor="center", width=150)
        self.tree.tag_configure('safe', background='#243E36', foreground='#D3D3D3')
        self.tree.tag_configure('danger', background='#5E3030', foreground='#D3D3D3')
        self.tree.tag_configure('whitelisted', background='#2E4053', foreground='#D5D8DC')
        self.tree.bind("<Double-1>", self.show_details_window)

        status_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        status_frame.grid(row=4, column=0, padx=20, pady=5, sticky="ew")
        status_frame.grid_columnconfigure(0, weight=1)
        self.status_bar = ctk.CTkLabel(status_frame, text="Pronto. Fai doppio clic su una riga per i dettagli.", text_color="gray", anchor="w", font=("", 14))
        self.status_bar.grid(row=0, column=0, sticky="ew")
        self.progress_bar = ctk.CTkProgressBar(status_frame)
        self.progress_bar.set(0)
        self.progress_bar.grid(row=0, column=1, sticky="ew", padx=20)

        self.scan_button = ctk.CTkButton(self, text="Avvia Scansione", command=self.start_scan_thread, corner_radius=8, height=40, font=("", 16))
        self.scan_button.grid(row=5, column=0, padx=20, pady=(10, 20), sticky="ew")

        self.load_from_db()

    def _go_back_to_menu(self):
        self.is_running = False
        self.destroy()
        import main_launcher
        app = main_launcher.MainMenu()
        app.mainloop()

    def _on_closing(self):
        self.is_running = False
        self.destroy()

    def _safe_update_gui(self, callback, *args, **kwargs):
        if self.winfo_exists():
            self.after(0, lambda: callback(*args, **kwargs))

    def _is_ip(self, value):
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError: return False

    def _is_port(self, value):
        return value.isdigit() and 1 <= int(value) <= 65535

    def clear_table(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.status_bar.configure(text="Tabella pulita.")
        self.progress_bar.set(0)
        
    def clear_all_data(self):
        self.flow_records = []
        self.clear_table()

    def load_csv(self):
        file_path = filedialog.askopenfilename(title="Seleziona file di Log", filetypes=(("Tutti i file", "*.*"),))
        if not file_path: return

        self.clear_all_data()

        db_results = database.get_all_results()
        db_map = {row[0]: (row[2], row[3], row[5]) for row in db_results} 
        
        all_unique_ips = set()
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    if not line.strip(): continue
                    items = re.split(r'\s+', line.strip())
                    
                    ips_in_line = []
                    ports_in_line = []
                    
                    for item in items:
                        cleaned_item = item.strip('"') 
                        if self._is_ip(cleaned_item):
                            ips_in_line.append(cleaned_item)
                        elif self._is_port(cleaned_item):
                            ports_in_line.append(int(cleaned_item))
                    
                    for ip in ips_in_line:
                        all_unique_ips.add(ip)
                    
                    if len(ips_in_line) >= 2:
                        record = {
                            "source_ip": ips_in_line[0],
                            "dest_ip": ips_in_line[1],
                            "ports": set(ports_in_line)
                        }
                        self.flow_records.append(record)

            for ip in sorted(list(all_unique_ips)):
                if ip in db_map:
                    malicious, total, whitelisted = db_map[ip]
                    status, tag = "Dal DB", 'safe'
                    if whitelisted:
                        status, tag = "WHITELISTED", 'whitelisted'
                    elif malicious is not None and malicious > 0:
                        status, tag = "Dal DB (DANNOSO)", 'danger'
                    
                    display_malicious = malicious if malicious is not None else ''
                    display_total = total if total is not None else ''
                    
                    self.tree.insert("", "end", values=(ip, display_malicious, display_total, status), tags=(tag,))
                else:
                    self.tree.insert("", "end", values=(ip, "", "", "In attesa"))
            
            self.status_bar.configure(text=f"Trovati {len(all_unique_ips)} IP unici. {len(self.flow_records)} flussi identificati.")
        except Exception as e:
            messagebox.showerror("Errore Lettura File", f"Impossibile leggere il file:\n{e}")


    def show_details_window(self, event):
        selected_item = self.tree.focus()
        if not selected_item: return
        
        values = self.tree.item(selected_item, 'values')
        selected_ip = values[0]
        
        details_win = ctk.CTkToplevel(self)
        details_win.title(f"Dettagli per {selected_ip}")
        details_win.geometry("650x550")
        details_win.transient(self)
        details_win.grab_set()

        title_label = ctk.CTkLabel(details_win, text=f"Dettagli per: {selected_ip}", font=ctk.CTkFont(size=22, weight="bold"))
        title_label.pack(pady=10, padx=20)
        
        actions_frame = ctk.CTkFrame(details_win, fg_color="transparent")
        actions_frame.pack(pady=10, padx=20, fill="x")
        
        whitelist_var = ctk.IntVar()
        def _toggle_whitelist_status():
            new_status_int = whitelist_var.get()
            database.set_whitelist_status(selected_ip, new_status_int)
            current_values = list(self.tree.item(selected_item, 'values'))
            if new_status_int == 1:
                new_tag, new_status_text = 'whitelisted', "WHITELISTED"
            else:
                is_malicious = False
                try: is_malicious = int(current_values[1]) > 0
                except (ValueError, IndexError): pass
                if is_malicious: new_tag, new_status_text = 'danger', "Rimosso (DANNOSO)"
                else: new_tag, new_status_text = 'safe', "Rimosso (Sicuro)"
            
            current_values[3] = new_status_text
            self.tree.item(selected_item, tags=(new_tag,), values=tuple(current_values))
            self.status_bar.configure(text=f"Stato whitelist per {selected_ip} aggiornato.")

        if database.is_whitelisted(selected_ip): whitelist_var.set(1)
        else: whitelist_var.set(0)
            
        whitelist_check = ctk.CTkCheckBox(actions_frame, text="Aggiungi alla Whitelist", variable=whitelist_var, command=_toggle_whitelist_status, font=ctk.CTkFont(size=18))
        whitelist_check.pack(side="left")

        def _open_virustotal_graph():
            url = f"https.www.virustotal.com/graph/{selected_ip}"
            webbrowser.open_new_tab(url)
            self.status_bar.configure(text=f"Apertura del grafico per {selected_ip}...")

        graph_button = ctk.CTkButton(actions_frame, text="Vai al Grafico VT", command=_open_virustotal_graph, fg_color="#1D8348", hover_color="#239B56", font=("", 14))
        graph_button.pack(side="right")

        flows_label = ctk.CTkLabel(details_win, text="Flussi di Comunicazione Associati", font=ctk.CTkFont(size=18))
        flows_label.pack(pady=(10,0), padx=20)
        
        textbox = ctk.CTkTextbox(details_win, wrap="word", font=("Consolas", 16))
        textbox.pack(pady=10, padx=20, expand=True, fill="both")
        
        relevant_flows = [flow for flow in self.flow_records if flow["source_ip"] == selected_ip or flow["dest_ip"] == selected_ip]
        if not relevant_flows:
            textbox.insert("end", "Nessun flusso di comunicazione trovato per questo IP nel file caricato.")
        else:
            for flow in relevant_flows:
                textbox.insert("end", f"--------------------------------------------------------\n")
                
                textbox.insert("end", f"SORGENTE: {flow['source_ip']}\n")
                textbox.insert("end", f"DESTINAZIONE: {flow['dest_ip']}\n\n")
                
                ports_list = sorted(list(flow["ports"]))
                textbox.insert("end", "Porte rilevate in questo flusso:\n")
                if not ports_list: textbox.insert("end", "  - Nessuna porta numerica trovata.\n")
                else:
                    for port in ports_list:
                        description = COMMON_PORTS.get(port, "Uso non standard")
                        role = " (Servizio)" if port < 1024 else " (Client)" if port >= 49152 else ""
                        textbox.insert("end", f"  - Porta {port:<5}: {description}{role}\n")
        textbox.configure(state="disabled")

    def run_scan(self, items_to_scan):
        self.scan_button.configure(state="disabled", text="Scansione in corso...")
        self.load_button.configure(state="disabled")
        self.clear_button.configure(state="disabled")
        api_key = self.api_key_entry.get()
        total_items_to_scan = len(items_to_scan)
        
        self._safe_update_gui(lambda: self.progress_bar.set(0))

        for i, item_id in enumerate(items_to_scan):
            if not self.is_running: return

            address = self.tree.item(item_id, 'values')[0]
            self._safe_update_gui(lambda addr=address, idx=i: self.status_bar.configure(text=f"Scansione... ({idx+1}/{total_items_to_scan}) - {addr}"))
            self._safe_update_gui(lambda id=item_id: self.tree.set(id, "status", "Analisi..."))
            
            result = virustotal_api.check_address(api_key, address)
            
            if self.is_running:
                self._safe_update_gui(self._update_tree_item, item_id, address, result)
                self._safe_update_gui(lambda val=(i + 1) / total_items_to_scan: self.progress_bar.set(val))
            
            time.sleep(API_DELAY)

        if self.is_running:
            self._safe_update_gui(self._finalize_scan_gui)

    def _update_tree_item(self, item_id, address, result):
        if self.winfo_exists():
            if result['status'] == 'Success':
                malicious_count, total_engines = result['malicious'], result['total']
                database.add_or_update_scan_result(address, malicious_count, total_engines)
                if database.is_whitelisted(address):
                    tag, status_text = 'whitelisted', 'WHITELISTED'
                elif malicious_count > 0:
                    tag, status_text = 'danger', 'Completato (DANNOSO)'
                else:
                    tag, status_text = 'safe', 'Completato (Sicuro)'
                self.tree.item(item_id, values=(address, malicious_count, total_engines, status_text), tags=(tag,))
            else:
                self.tree.set(item_id, "status", result.get('message', 'Errore'))

    def _finalize_scan_gui(self):
        self.status_bar.configure(text="Scansione completata.")
        self.scan_button.configure(state="normal", text="Avvia Scansione Indirizzi Nuovi")
        self.load_button.configure(state="normal")
        self.clear_button.configure(state="normal")

    def load_from_db(self):
        self.clear_table()
        results = database.get_all_results()
        for row in results:
            address, _, malicious, total, _, whitelisted = row
            
            status, tag = "Dal DB", 'safe'
            if whitelisted:
                status, tag = "WHITELISTED", 'whitelisted'
            elif malicious is not None and malicious > 0:
                status, tag = "Dal DB (DANNOSO)", 'danger'

            display_malicious = malicious if malicious is not None else ''
            display_total = total if total is not None else ''
            
            self.tree.insert("", "end", values=(address, display_malicious, display_total, status), tags=(tag,))
            
        self.status_bar.configure(text=f"Caricati {len(results)} risultati dal DB.")
        
    def start_scan_thread(self):
        api_key = self.api_key_entry.get()
        if not api_key:
            messagebox.showwarning("API Key Mancante", "Per favore, inserisci la tua chiave API.")
            return
        items_to_scan = [item for item in self.tree.get_children() if self.tree.item(item, 'values')[3] == "In attesa"]
        if not items_to_scan:
            messagebox.showinfo("Nessuna Nuova Scansione", "Non ci sono nuovi indirizzi da scansionare nella lista.")
            return
        scan_thread = threading.Thread(target=self.run_scan, args=(items_to_scan,), daemon=True)
        scan_thread.start()
