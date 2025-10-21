# modules/auxiliary/listener/tcp_listener.py
"""
TCP Listener module (blocking). Uses lib.reverse_core.listener()
"""

from core.module import RzfModuleBase
from lib.reverse_core import _listener_handler

class Module(RzfModuleBase):
    NAME = "Simple TCP Listener"
    DESCRIPTION = "Listens for an incoming connection and prints incoming data to console (blocking)."
    AUTHOR = ["cilok"]
    OPTIONS = {
        "BIND_IP": {"desc": "IP to bind (0.0.0.0 for all)", "default": "0.0.0.0", "type": str, "required": True},
        "BIND_PORT": {"desc": "Port to bind/listen", "default": 4444, "type": int, "required": True},
    }

    def run(self):
        bind_ip = self.get("BIND_IP")
        bind_port = self.get("BIND_PORT")
        print(f"[*] Listener starting on {bind_ip}:{bind_port} (blocking). Use Ctrl-C to stop.")
        try:
            _listener_handler(bind_ip=bind_ip, bind_port=bind_port, verbose=False)
        except KeyboardInterrupt:
            print("[*] Listener interrupted by user (Ctrl-C).")
        except Exception as e:
            print(f"[!] Listener error: {e}")
