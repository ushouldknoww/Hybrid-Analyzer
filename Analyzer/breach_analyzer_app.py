# breach_analyzer_app.py 
import customtkinter as ctk
from tkinter import filedialog, messagebox
import threading
import requests
import re
import os

ctk.set_appearance_mode("Dark")

class BreachAnalyzerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.is_running = True
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.title("Analizzatore Data Breaches")
        self.geometry("800x650") 

        self.file_path = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        back_button = ctk.CTkButton(self, text="← Menu Principale", command=self._go_back_to_menu, width=150, fg_color="transparent", hover_color="#565B5E", font=("", 14))
        back_button.grid(row=0, column=0, padx=20, pady=(10, 0), sticky="w")

        top_frame = ctk.CTkFrame(self)
        top_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        top_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(top_frame, text="BreachDir. API Key:", font=("", 14)).grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.api_key_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci la tua chiave API", font=("", 14))
        self.api_key_entry.grid(row=0, column=1, padx=10, pady=10, sticky="ew")
        
        ctk.CTkLabel(top_frame, text="Termine di Ricerca:", font=("", 14)).grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.search_term_entry = ctk.CTkEntry(top_frame, placeholder_text="Inserisci email, username o IP...", font=("", 14))
        self.search_term_entry.grid(row=1, column=1, padx=10, pady=10, sticky="ew")

        load_frame = ctk.CTkFrame(self)
        load_frame.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="ew")
        
        self.load_button = ctk.CTkButton(load_frame, text="Carica File)", command=self.load_file, font=("", 14))
        self.load_button.pack(side="left", padx=10, pady=10)
        
        self.file_label = ctk.CTkLabel(load_frame, text="Nessun file selezionato", text_color="gray", font=("", 14))
        self.file_label.pack(side="left", padx=10, pady=10)
        
        analyze_frame = ctk.CTkFrame(self, fg_color="transparent")
        analyze_frame.grid(row=3, column=0, padx=20, pady=5, sticky="ew")
        analyze_frame.grid_columnconfigure((0, 1), weight=1)

        self.analyze_single_button = ctk.CTkButton(analyze_frame, text="Avvia Ricerca Singola", command=self.start_single_analysis, height=40, font=("", 14))
        self.analyze_single_button.grid(row=0, column=0, padx=(0, 5), sticky="ew")

        self.analyze_file_button = ctk.CTkButton(analyze_frame, text="Avvia Analisi da File", command=self.start_file_analysis, height=40, font=("", 14))
        self.analyze_file_button.grid(row=0, column=1, padx=(5, 0), sticky="ew")

        self.result_textbox = ctk.CTkTextbox(self, wrap="word", font=("Consolas", 16))
        self.result_textbox.grid(row=4, column=0, padx=20, pady=10, sticky="nsew")
        
        self.status_bar = ctk.CTkLabel(self, text="Pronto.", text_color="gray", anchor="w", font=("", 14))
        self.status_bar.grid(row=5, column=0, padx=20, pady=10, sticky="ew")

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
    
    def _set_buttons_state(self, state):
        """Abilita o disabilita tutti i pulsanti di interazione."""
        self.analyze_single_button.configure(state=state)
        self.analyze_file_button.configure(state=state)
        self.load_button.configure(state=state)

    def load_file(self):
        """Apre una finestra di dialogo per selezionare un file."""
        path = filedialog.askopenfilename(
            title="Seleziona un file di testo o CSV",
            filetypes=(("Text Files", "*.txt"), ("CSV Files", "*.csv"), ("Tutti i file", "*.*"))
        )
        if path:
            self.file_path = path
            self.file_label.configure(text=os.path.basename(path))
            self.status_bar.configure(text=f"File '{os.path.basename(path)}' caricato. Pronto per l'analisi.")

    def start_single_analysis(self):
        api_key = self.api_key_entry.get()
        search_term = self.search_term_entry.get()
        if not api_key or not search_term:
            messagebox.showwarning("Dati Mancanti", "Inserisci sia la chiave API sia un termine di ricerca.")
            return

        self._set_buttons_state("disabled")
        self.analyze_single_button.configure(text="Ricerca in corso...")
        self.result_textbox.delete("1.0", "end")
        threading.Thread(target=self.run_single_analysis_worker, args=(api_key, search_term), daemon=True).start()
    
    def start_file_analysis(self):
        api_key = self.api_key_entry.get()
        if not api_key:
            messagebox.showwarning("Dati Mancanti", "Inserisci la chiave API.")
            return
        if not self.file_path:
            messagebox.showwarning("File Mancante", "Per favore, carica un file prima di avviare l'analisi.")
            return

        self._set_buttons_state("disabled")
        self.analyze_file_button.configure(text="Analisi in corso...")
        self.result_textbox.delete("1.0", "end")
        threading.Thread(target=self.run_file_analysis_worker, args=(api_key,), daemon=True).start()

    def _get_search_method(self, term):
        if re.match(r"[^@]+@[^@]+\.[^@]+", term):
            return "email"
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", term):
            return "ip"
        return "username"

    def run_single_analysis_worker(self, api_key, search_term):
        try:
            self._perform_breach_check(api_key, search_term)
        finally:
            self._safe_update_gui(lambda: self.status_bar.configure(text="Ricerca completata."))
            self._safe_update_gui(lambda: self._set_buttons_state("normal"))
            self._safe_update_gui(lambda: self.analyze_single_button.configure(text="Avvia Ricerca Singola"))
            
    def run_file_analysis_worker(self, api_key):
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            

            terms_to_check = set(re.split(r'[\s,;]+', content))
            terms_to_check = {term for term in terms_to_check if term} 
            
            total_terms = len(terms_to_check)
            for i, term in enumerate(terms_to_check):
                if not self.is_running: break
                
                self._safe_update_gui(lambda t=term, idx=i: self.status_bar.configure(text=f"Scansione ({idx+1}/{total_terms}): {t}"))
                self._perform_breach_check(api_key, term)

        except FileNotFoundError:
            self._safe_update_gui(lambda: messagebox.showerror("Errore", "File non trovato."))
        except Exception as e:
            self._safe_update_gui(lambda: messagebox.showerror("Errore", f"Si è verificato un errore: {e}"))
        finally:
            if self.is_running:
                self._safe_update_gui(lambda: self.status_bar.configure(text=f"Analisi da file completata. Analizzati {total_terms} termini unici."))
            self._safe_update_gui(lambda: self._set_buttons_state("normal"))
            self._safe_update_gui(lambda: self.analyze_file_button.configure(text="Avvia Analisi da File"))

    def _perform_breach_check(self, api_key, search_term):
        search_method = self._get_search_method(search_term)
        
        url = "https://BreachDirectory.com/api_usage"
        params = {"method": search_method, "key": api_key, "query": search_term}
        headers = {'User-Agent': 'Mozilla/5.0'}
        
        try:
            response = requests.get(url, params=params, headers=headers)
            
            if not response.text:
                error_text = f"--- ERRORE PER: {search_term} ---\nIl server ha restituito una risposta vuota.\n\n"
                self._safe_update_gui(lambda e=error_text: self.result_textbox.insert("end", e))
                return

            data = response.json()

            if response.status_code == 200 and isinstance(data, list):
                if not data:
                    report = f"--- NESSUN RISULTATO PER: {search_term} ---\n\n"
                    self._safe_update_gui(lambda r=report: self.result_textbox.insert("end", r))
                    return

                report = f"--- REPORT VIOLAZIONI PER: {search_term} ---\n"
                report += f"Trovato in {len(data)} violazioni di dati.\n\n"
                
                for breach in data:
                    report += f"----------------------------------------\n"
                    title = breach.get('title', 'N/D')
                    domain = breach.get('domain', 'N/D')
                    email = breach.get('email', 'N/D')
                    username = breach.get('username')
                    ip = breach.get('ip')
                    report += f"Fonte: {title} ({domain})\n"
                    report += f"  - Email: {email}\n"
                    if username: report += f"  - Username: {username}\n"
                    if ip: report += f"  - Indirizzo IP: {ip}\n"
                report += "\n"
                self._safe_update_gui(lambda r=report: self.result_textbox.insert("end", r))
            else:
                error_text = f"--- ERRORE API PER: {search_term} ---\n{response.status_code} - {data.get('error', 'Errore sconosciuto')}\n\n"
                self._safe_update_gui(lambda e=error_text: self.result_textbox.insert("end", e))

        except requests.RequestException as e:
            error_text = f"--- ERRORE CONNESSIONE PER: {search_term} ---\n{e}\n\n"
            self._safe_update_gui(lambda e=error_text: self.result_textbox.insert("end", e))
        except requests.exceptions.JSONDecodeError:
            error_text = f"--- ERRORE DECODIFICA PER: {search_term} ---\nLa risposta non è JSON: {response.text}\n\n"
            self._safe_update_gui(lambda e=error_text: self.result_textbox.insert("end", e))
