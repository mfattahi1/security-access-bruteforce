#!/usr/bin/env python3

import os
import time
from datetime import datetime


class Logger:
    def __init__(self, logfile="auto", script="script"):
        if logfile == "auto":
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            logdir = os.path.join(os.path.dirname(__file__), "..", "logs")
            os.makedirs(logdir, exist_ok=True)
            self.logfile = os.path.join(logdir, f"{script}_{timestamp}.log")
        else:
            self.logfile = logfile
        
        self.script = script
        self._write_header()
    
    def _write_header(self):
        with open(self.logfile, "w") as f:
            f.write(f"Script: {self.script}\n")
            f.write(f"Started: {datetime.now().isoformat()}\n")
            f.write("-" * 80 + "\n")
    
    def log(self, state="", action="", req="", resp="", result=""):
        timestamp = datetime.now().isoformat()
        line = f"{timestamp} | {state:<12} | {action:<30} | {req:<20} | {resp:<20} | {result}\n"
        
        with open(self.logfile, "a") as f:
            f.write(line)
