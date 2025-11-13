"""
Cyber DDoS Guard GUI Application
Developer: @Recon
Release: 11/13/2025

Description:
This application monitors network traffic and detects potential DDoS attacks in real-time.
It connects to a designated server to receive per-IP traffic statistics and provides:
- Real-time graphical monitoring of Gbps and packets/sec.
- Detection of high-traffic IPs exceeding configurable thresholds.
- Auto-blocking using IPSet.
- Auto-patching of detected floods via iptables.
- Dynamic RGB title label for visual flair.
- Buttons with labels to toggle features (Auto Block, IPSet Mode, Auto Patch Floods).
- Log viewing and signature addition.
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox, simpledialog
import socket
import threading
import time
import json
from collections import deque
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import os

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

SERVER_IP = ""
SERVER_PORT = 9999
DDOS_GBPS_THRESHOLD = 1.0
DDOS_PPS_THRESHOLD = 5000
SUSTAINED_SECONDS = 5

class CyberDDoSGuard(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("⚡ DDOSGUARD ⚡")
        self.geometry("1200x700")
        self.configure(fg_color="#0a0a0a")
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.client_socket = None
        self.running = False
        self.ip_stats = {}
        self.graph_data = deque(maxlen=60)
        self.detected_ddos = set()
        self.signatures = ["GET /", "USER ", "NTP"]
        self.ip_history = {}
        self.interface = tk.StringVar()
        self.auto_block = tk.BooleanVar(value=False)
        self.ipset_mode = tk.BooleanVar(value=False)
        self.auto_patch = tk.BooleanVar(value=False)
        self.rgb_colors = [(255,0,0),(255,127,0),(255,255,0),(0,255,0),(0,0,255),(75,0,130),(148,0,211)]
        self.rgb_index = 0
        self.create_ui()
        threading.Thread(target=self.connect_to_server_loop, daemon=True).start()

    def create_ui(self):
        self.title_label = ctk.CTkLabel(self, text="⚡ DDOSGUARD ⚡", font=("Orbitron", 28, "bold"))
        self.title_label.pack(pady=10)
        threading.Thread(target=self.rgb_title_loop, daemon=True).start()

        control_frame = ctk.CTkFrame(self, fg_color="#111111", corner_radius=10)
        control_frame.pack(pady=10, padx=10, fill="x")

        self.interface_entry = ctk.CTkEntry(control_frame, textvariable=self.interface, width=150, fg_color="#222222", text_color="#00ff00")
        self.interface_entry.grid(row=0, column=1, padx=5, pady=5)
        ctk.CTkLabel(control_frame, text="Interface:", text_color="#ff00ff").grid(row=0, column=0, padx=5, pady=5)

        self.auto_block_btn = ctk.CTkButton(control_frame, text="Auto Block: OFF", command=self.toggle_auto_block)
        self.auto_block_btn.grid(row=1, column=0, padx=5, pady=5)
        self.ipset_mode_btn = ctk.CTkButton(control_frame, text="IPSet Mode: OFF", command=self.toggle_ipset_mode)
        self.ipset_mode_btn.grid(row=1, column=1, padx=5, pady=5)
        self.auto_patch_btn = ctk.CTkButton(control_frame, text="Auto Patch: OFF", command=self.toggle_auto_patch)
        self.auto_patch_btn.grid(row=1, column=2, padx=5, pady=5)

        self.add_sig_btn = ctk.CTkButton(control_frame, text="Add Signature", command=self.add_signature_ui, fg_color="#00ff00", hover_color="#00ffff")
        self.add_sig_btn.grid(row=2, column=0, padx=5, pady=5)
        self.show_logs_btn = ctk.CTkButton(control_frame, text="Show Logs", command=self.show_logs, fg_color="#ff00ff", hover_color="#00ffff")
        self.show_logs_btn.grid(row=2, column=1, padx=5, pady=5)

        bottom_frame = ctk.CTkFrame(self, fg_color="#111111", corner_radius=10)
        bottom_frame.pack(pady=10, padx=10, fill="both", expand=True)

        self.stats_text = ctk.CTkTextbox(bottom_frame, fg_color="#0a0a0a", text_color="#00ffff", font=("Consolas", 12), corner_radius=5)
        self.stats_text.pack(side="left", fill="both", expand=True, padx=10, pady=10)

        graph_frame = ctk.CTkFrame(bottom_frame, fg_color="#111111", corner_radius=10)
        graph_frame.pack(side="right", fill="both", expand=True, padx=10, pady=10)

        self.figure = Figure(figsize=(5,4), dpi=100, facecolor="#0a0a0a")
        self.ax = self.figure.add_subplot(111, facecolor="#0a0a0a")
        self.ax.tick_params(colors='cyan', which='both')
        self.ax.set_title("Top IP Traffic", color='cyan')
        self.ax.set_xlabel("Time (s)", color='cyan')
        self.ax.set_ylabel("Gbps", color='cyan')
        self.ax2 = self.ax.twinx()
        self.ax2.set_ylabel("Packets/s", color='yellow')
        self.ax2.tick_params(colors='yellow')

        self.line_bandwidth, = self.ax.plot([], [], color='magenta', linewidth=2, label='Gbps')
        self.line_pps, = self.ax2.plot([], [], color='yellow', linewidth=2, label='PPS')
        self.ax.legend(loc='upper left', facecolor="#111111", labelcolor='cyan')
        self.ax2.legend(loc='upper right', facecolor="#111111", labelcolor='yellow')

        self.canvas = FigureCanvasTkAgg(self.figure, master=graph_frame)
        self.canvas.get_tk_widget().pack(fill="both", expand=True)

        self.status_label = ctk.CTkLabel(self, text="Status: Connecting...", font=("Orbitron", 14), text_color="#ff00ff")
        self.status_label.pack(pady=5)

        self.update_ui_loop()

    def rgb_title_loop(self):
        while True:
            r,g,b = self.rgb_colors[self.rgb_index]
            self.title_label.configure(text_color=f'#{r:02x}{g:02x}{b:02x}')
            self.rgb_index = (self.rgb_index + 1) % len(self.rgb_colors)
            time.sleep(0.3)

    def toggle_auto_block(self):
        self.auto_block.set(not self.auto_block.get())
        self.auto_block_btn.configure(text=f"Auto Block: {'ON' if self.auto_block.get() else 'OFF'}")

    def toggle_ipset_mode(self):
        self.ipset_mode.set(not self.ipset_mode.get())
        self.ipset_mode_btn.configure(text=f"IPSet Mode: {'ON' if self.ipset_mode.get() else 'OFF'}")

    def toggle_auto_patch(self):
        self.auto_patch.set(not self.auto_patch.get())
        self.auto_patch_btn.configure(text=f"Auto Patch: {'ON' if self.auto_patch.get() else 'OFF'}")

    def recv_exact(self, n):
        data = b''
        while len(data) < n:
            try:
                chunk = self.client_socket.recv(n - len(data))
            except Exception:
                return None
            if not chunk:
                return None
            data += chunk
        return data

    def connect_to_server_loop(self):
        while True:
            try:
                self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.client_socket.connect((SERVER_IP, SERVER_PORT))
                self.running = True
                self.status_label.configure(text="Status: Connected")
                threading.Thread(target=self.receive_stats_loop, daemon=True).start()
                break
            except Exception as e:
                self.status_label.configure(text=f"Status: Reconnect failed: {e}")
                time.sleep(5)

    def receive_stats_loop(self):
        while self.running:
            try:
                raw_len = self.recv_exact(4)
                if raw_len is None:
                    break
                msg_len = int.from_bytes(raw_len, 'big')
                data = self.recv_exact(msg_len)
                if data is None:
                    break
                stats = json.loads(data.decode())
                self.ip_stats = {ip: v for ip, v in stats.items()}
            except Exception as e:
                print("Receive error:", e)
                break
        self.running = False
        self.status_label.configure(text="Status: Disconnected. Reconnecting...")
        threading.Thread(target=self.connect_to_server_loop, daemon=True).start()

    def update_ui_loop(self):
        self.update_stats()
        self.update_graph()
        self.after(1000, self.update_ui_loop)

    def update_stats(self):
        self.stats_text.delete("1.0", tk.END)
        sorted_ips = sorted(self.ip_stats.items(), key=lambda x: x[1]['bytes'], reverse=True)[:10]
        display = f"{'IP':<15} {'Bytes':<10} {'Pckts':<7} {'Syn':<5} {'Udp':<5} {'Icmp':<5}\n" + "-"*60 + "\n"
        total_bytes = 0
        total_packets = 0

        for ip, s in sorted_ips:
            display += f"{ip:<15} {s['bytes']:<10} {s['packets']:<7} {s['syns']:<5} {s['udp']:<5} {s['icmp']:<5}\n"
            total_bytes += s['bytes']
            total_packets += s['packets']
            if ip not in self.ip_history:
                self.ip_history[ip] = deque(maxlen=SUSTAINED_SECONDS)
            self.ip_history[ip].append(s['packets'])
            avg_pps = sum(self.ip_history[ip])/len(self.ip_history[ip])
            gbps = (s['bytes']*8)/1_000_000_000

            if gbps > DDOS_GBPS_THRESHOLD and avg_pps > DDOS_PPS_THRESHOLD:
                if ip not in self.detected_ddos:
                    self.detected_ddos.add(ip)
                    log = f"[ALERT] {ip} detected (Gbps={gbps:.2f}, Avg PPS={avg_pps:.0f})\n"
                    with open("ddos_guard.log", "a") as f:
                        f.write(log)
                    print(log)
                    messagebox.showwarning("DDoS Detected", log)
                    if self.auto_block.get() and self.ipset_mode.get():
                        self.block_ip(ip)
                    if self.auto_patch.get():
                        self.auto_patch_flood(ip)

        self.stats_text.insert(tk.END, display)
        gbps_total = (total_bytes*8)/1_000_000_000
        self.graph_data.append((gbps_total, total_packets))

    def update_graph(self):
        if not self.graph_data:
            return
        gbps_list = [x[0] for x in self.graph_data]
        pps_list = [x[1] for x in self.graph_data]
        x = range(len(self.graph_data))
        self.line_bandwidth.set_data(x, gbps_list)
        self.line_pps.set_data(x, pps_list)
        self.ax.set_xlim(0, max(len(self.graph_data), 60))
        self.ax.set_ylim(0, max(max(gbps_list, default=1)*1.2, 1))
        self.ax2.set_ylim(0, max(max(pps_list, default=1)*1.2, 100))
        self.canvas.draw()

    def add_signature_ui(self):
        sig = simpledialog.askstring("Add Signature", "Enter signature:")
        if sig:
            self.signatures.append(sig)

    def show_logs(self):
        try:
            with open('ddos_guard.log','r') as f:
                logs = f.read()
            messagebox.showinfo("Logs", logs)
        except:
            messagebox.showinfo("Logs", "No logs found.")

    def block_ip(self, ip):
        try:
            os.system(f"sudo ipset add ddos_block {ip}")
            print(f"[BLOCKED] {ip}")
        except Exception as e:
            print(f"[ERROR BLOCKING] {ip}: {e}")

    def auto_patch_flood(self, ip):
        print(f"[AUTO PATCH] Applying flood mitigation for {ip}")
        try:
            os.system(f"sudo iptables -I INPUT -s {ip} -j DROP")
        except Exception as e:
            print(f"[ERROR PATCHING] {ip}: {e}")

    def on_close(self):
        self.running = False
        if self.client_socket:
            self.client_socket.close()
        self.destroy()


if __name__ == "__main__":
    app = CyberDDoSGuard()
    app.mainloop()
