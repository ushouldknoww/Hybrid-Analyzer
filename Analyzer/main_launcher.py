# main_launcher.py 
import customtkinter as ctk
from ip_analyzer_app import VirusTotalApp
from pcap_analyzer_app import WiresharkAnalyzerApp

class AppController:
    def __init__(self):
        self.current_window = None
        self.run("menu")

    def run(self, app_name):
        if self.current_window:
            if hasattr(self.current_window, 'is_running'):
                self.current_window.is_running = False
            self.current_window.destroy()
            self.current_window = None

        if app_name == "quit":
            return

        if app_name == "menu":
            self.current_window = MainMenu(self.run)
        elif app_name == "ip_analyzer":
            self.current_window = VirusTotalApp(self.run)
        elif app_name == "pcap_analyzer":
            self.current_window = WiresharkAnalyzerApp(self.run)
        
        if self.current_window:
            self.current_window.mainloop()

class MainMenu(ctk.CTk):
    def __init__(self, switch_callback):
        super().__init__()
        self.switch_callback = switch_callback
        self.title("Strumento di Analisi")
        self.iconbitmap("icon.ico")
        self.geometry("500x300")
        self.protocol("WM_DELETE_WINDOW", lambda: self.switch_callback("quit"))

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure((0, 1), weight=1)
        
        ctk.CTkLabel(self, text="Seleziona il tipo di analisi:", font=ctk.CTkFont(size=20, weight="bold")).grid(row=0, column=0, padx=20, pady=20)
        
        button_frame = ctk.CTkFrame(self, fg_color="transparent")
        button_frame.grid(row=1, column=0, padx=20, pady=20)
        button_frame.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(button_frame, text="Analisi IP", command=lambda: self.switch_callback("ip_analyzer"), height=60, font=ctk.CTkFont(size=14)).grid(row=0, column=0, padx=10, sticky="ew")
        ctk.CTkButton(button_frame, text="Analisi Wireshark", command=lambda: self.switch_callback("pcap_analyzer"), height=60, font=ctk.CTkFont(size=14)).grid(row=0, column=1, padx=10, sticky="ew")

if __name__ == "__main__":
    AppController()
