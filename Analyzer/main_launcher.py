# main_launcher.py
import customtkinter as ctk

ctk.set_appearance_mode("Dark")

class MainMenu(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Strumento di Analisi")
        self.iconbitmap("icon.ico")
        self.geometry("600x300")
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure((0, 1), weight=1)
        
        ctk.CTkLabel(self, text="Seleziona il tipo di analisi:", font=ctk.CTkFont(size=20, weight="bold")).grid(row=0, column=0, padx=20, pady=20)
        
        button_frame = ctk.CTkFrame(self, fg_color="transparent")
        button_frame.grid(row=1, column=0, padx=20, pady=20)
        button_frame.grid_columnconfigure((0, 1, 2), weight=1)

        ctk.CTkButton(button_frame, text="Analisi IP", command=self.open_ip_analyzer, height=60, font=ctk.CTkFont(size=14)).grid(row=0, column=0, padx=10, sticky="ew")
        ctk.CTkButton(button_frame, text="Analisi Wireshark", command=self.open_pcap_analyzer, height=60, font=ctk.CTkFont(size=14)).grid(row=0, column=1, padx=10, sticky="ew")
        ctk.CTkButton(button_frame, text="Analisi Credenziali", command=self.open_breach_analyzer, height=60, font=ctk.CTkFont(size=14)).grid(row=0, column=2, padx=10, sticky="ew")

    def open_ip_analyzer(self):
        self.destroy()
        from ip_analyzer_app import VirusTotalApp
        app = VirusTotalApp()
        app.mainloop()

    def open_pcap_analyzer(self):
        self.destroy()
        from pcap_analyzer_app import WiresharkAnalyzerApp
        app = WiresharkAnalyzerApp()
        app.mainloop()
    
    def open_breach_analyzer(self):
        self.destroy()
        from breach_analyzer_app import BreachAnalyzerApp
        app = BreachAnalyzerApp()
        app.mainloop()

if __name__ == "__main__":
    app = MainMenu()
    app.mainloop()
