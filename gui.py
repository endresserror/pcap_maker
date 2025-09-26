#!/usr/bin/env python3

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import os
import sys
import threading
from typing import Optional
from io import StringIO
import contextlib

from scenario_parser import ScenarioParser
from state_manager import StateManager
from packet_builder import PacketBuilder
from pcap_writer import PcapWriter


class PcapMakerGUI:
    def __init__(self, root):
        self.root = root
        self.setup_window()
        self.setup_variables()
        self.setup_gui()

    def setup_window(self):
        self.root.title("PCAP Maker - Network Packet Generator")
        self.root.geometry("800x600")
        self.root.configure(bg="#000000")
        self.root.resizable(True, True)

        # Configure style for old-school look
        self.style = ttk.Style()
        self.style.theme_use('clam')

        # Configure colors for old-school black/white theme
        self.style.configure('TFrame', background='#000000')
        self.style.configure('TLabel', background='#000000', foreground='#ffffff',
                           font=('Courier', 10))
        self.style.configure('TButton', background='#333333', foreground='#ffffff',
                           font=('Courier', 9), relief='raised')
        self.style.map('TButton',
                      background=[('active', '#555555')])
        self.style.configure('TEntry', fieldbackground='#333333', foreground='#ffffff',
                           font=('Courier', 9))

    def setup_variables(self):
        self.scenario_file = tk.StringVar()
        self.output_file = tk.StringVar()
        self.verbose = tk.BooleanVar()

    def setup_gui(self):
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)

        # Title
        title_label = ttk.Label(main_frame, text="═══ PCAP MAKER v1.0 ═══",
                               font=('Courier', 14, 'bold'))
        title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))

        # Scenario file section
        ttk.Label(main_frame, text="Scenario File:").grid(row=1, column=0, sticky=tk.W, padx=(0, 5))
        scenario_entry = ttk.Entry(main_frame, textvariable=self.scenario_file, width=50)
        scenario_entry.grid(row=1, column=1, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(main_frame, text="Browse",
                  command=self.browse_scenario_file).grid(row=1, column=2)

        # Output file section
        ttk.Label(main_frame, text="Output File:").grid(row=2, column=0, sticky=tk.W, padx=(0, 5), pady=(10, 0))
        output_entry = ttk.Entry(main_frame, textvariable=self.output_file, width=50)
        output_entry.grid(row=2, column=1, sticky=(tk.W, tk.E), padx=(0, 5), pady=(10, 0))
        ttk.Button(main_frame, text="Save As",
                  command=self.browse_output_file).grid(row=2, column=2, pady=(10, 0))

        # Options section
        options_frame = ttk.Frame(main_frame)
        options_frame.grid(row=3, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(20, 0))

        verbose_check = tk.Checkbutton(options_frame, text="Verbose output",
                                     variable=self.verbose,
                                     bg="#000000", fg="#ffffff",
                                     selectcolor="#333333",
                                     font=('Courier', 10))
        verbose_check.grid(row=0, column=0, sticky=tk.W)

        # Control buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=4, column=0, columnspan=3, pady=(20, 0))

        generate_btn = ttk.Button(button_frame, text="[ GENERATE PCAP ]",
                                 command=self.generate_pcap)
        generate_btn.grid(row=0, column=0, padx=(0, 10))

        clear_btn = ttk.Button(button_frame, text="[ CLEAR ]",
                              command=self.clear_fields)
        clear_btn.grid(row=0, column=1, padx=(0, 10))

        exit_btn = ttk.Button(button_frame, text="[ EXIT ]",
                             command=self.root.quit)
        exit_btn.grid(row=0, column=2)

        # Output console
        console_label = ttk.Label(main_frame, text="Console Output:")
        console_label.grid(row=5, column=0, sticky=tk.W, pady=(20, 5))

        # Create console with old-school styling
        console_frame = tk.Frame(main_frame, bg="#000000", relief=tk.SUNKEN, bd=2)
        console_frame.grid(row=6, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 0))
        console_frame.columnconfigure(0, weight=1)
        console_frame.rowconfigure(0, weight=1)
        main_frame.rowconfigure(6, weight=1)

        self.console = scrolledtext.ScrolledText(
            console_frame,
            height=15,
            bg="#000000",
            fg="#00ff00",  # Green text for terminal feel
            font=('Courier', 9),
            insertbackground="#00ff00",
            wrap=tk.WORD
        )
        self.console.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var,
                              relief=tk.SUNKEN, anchor=tk.W)
        status_bar.grid(row=7, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(10, 0))

        self.log("PCAP Maker initialized.")
        self.log("Load a YAML scenario file to begin.")

    def browse_scenario_file(self):
        filename = filedialog.askopenfilename(
            title="Select Scenario File",
            filetypes=[("YAML files", "*.yaml *.yml"), ("All files", "*.*")]
        )
        if filename:
            self.scenario_file.set(filename)
            # Auto-suggest output filename based on scenario file
            base_name = os.path.splitext(os.path.basename(filename))[0]
            suggested_output = os.path.join(os.path.dirname(filename), f"{base_name}_output.pcap")
            if not self.output_file.get():
                self.output_file.set(suggested_output)

    def browse_output_file(self):
        filename = filedialog.asksaveasfilename(
            title="Save PCAP File As",
            defaultextension=".pcap",
            filetypes=[("PCAP files", "*.pcap"), ("All files", "*.*")]
        )
        if filename:
            self.output_file.set(filename)

    def clear_fields(self):
        self.scenario_file.set("")
        self.output_file.set("")
        self.verbose.set(False)
        self.console.delete(1.0, tk.END)
        self.status_var.set("Ready")
        self.log("Fields cleared.")

    def log(self, message: str, level: str = "INFO"):
        timestamp = ""
        if level == "ERROR":
            message = f"ERROR: {message}"
        elif level == "WARNING":
            message = f"WARNING: {message}"

        self.console.insert(tk.END, f"{message}\n")
        self.console.see(tk.END)
        self.root.update_idletasks()

    def validate_inputs(self) -> bool:
        if not self.scenario_file.get():
            messagebox.showerror("Error", "Please select a scenario file.")
            return False

        if not os.path.exists(self.scenario_file.get()):
            messagebox.showerror("Error", f"Scenario file not found: {self.scenario_file.get()}")
            return False

        if not self.output_file.get():
            messagebox.showerror("Error", "Please specify an output file.")
            return False

        return True

    def generate_pcap(self):
        if not self.validate_inputs():
            return

        # Disable the generate button to prevent multiple executions
        self.root.nametowidget('.!frame.!frame2.!button').configure(state='disabled')
        self.status_var.set("Generating PCAP...")
        self.console.delete(1.0, tk.END)

        # Run generation in a separate thread to keep GUI responsive
        thread = threading.Thread(target=self._generate_pcap_thread)
        thread.daemon = True
        thread.start()

    def _generate_pcap_thread(self):
        try:
            scenario_file = self.scenario_file.get()
            output_file = self.output_file.get()
            verbose = self.verbose.get()

            self.log(f"Loading scenario file: {scenario_file}")

            # Parse scenario
            parser = ScenarioParser()
            try:
                scenario = parser.parse_file(scenario_file)
            except Exception as e:
                self.log(f"Failed to parse scenario file: {e}", "ERROR")
                self._enable_generate_button()
                return

            # Override output file if specified
            output_file = output_file if output_file else scenario.config.get('output_file', 'output.pcap')

            if verbose:
                self.log(f"Output file: {output_file}")
                self.log(f"Number of packets to generate: {len(scenario.packets)}")

            # Initialize state manager and packet builder
            state_manager = StateManager(scenario.config.get('auto_fields', {}))
            packet_builder = PacketBuilder(state_manager, scenario.config.get('variables', {}))

            packets = []

            # Generate packets
            for i, packet_def in enumerate(scenario.packets):
                try:
                    if verbose:
                        desc = packet_def.get('description', f'Packet {i+1}')
                        self.log(f"Building packet: {desc}")

                    packet = packet_builder.build_packet(packet_def)
                    packets.append(packet)

                    # Update progress
                    progress = f"Generated {i+1}/{len(scenario.packets)} packets"
                    self.root.after(0, lambda p=progress: self.status_var.set(p))

                except Exception as e:
                    self.log(f"Failed to build packet {i+1}: {e}", "ERROR")
                    self._enable_generate_button()
                    return

            # Write PCAP file
            try:
                if verbose:
                    self.log(f"Writing PCAP file: {output_file}")

                writer = PcapWriter()
                writer.write(packets, output_file)

            except Exception as e:
                self.log(f"Failed to write PCAP file: {e}", "ERROR")
                self._enable_generate_button()
                return

            # Success
            self.log(f"PCAP file generated successfully: {output_file}")
            self.log(f"Total packets generated: {len(packets)}")
            self.root.after(0, lambda: self.status_var.set("Generation completed"))

            # Show success message
            self.root.after(0, lambda: messagebox.showinfo(
                "Success",
                f"PCAP file generated successfully!\n\nOutput: {output_file}\nPackets: {len(packets)}"
            ))

        except Exception as e:
            self.log(f"Unexpected error: {e}", "ERROR")
            self.root.after(0, lambda: messagebox.showerror("Error", f"Unexpected error: {e}"))
        finally:
            self._enable_generate_button()

    def _enable_generate_button(self):
        self.root.after(0, lambda: self.root.nametowidget('.!frame.!frame2.!button').configure(state='normal'))
        self.root.after(0, lambda: self.status_var.set("Ready"))


def main():
    root = tk.Tk()
    app = PcapMakerGUI(root)

    # Center the window
    root.update_idletasks()
    x = (root.winfo_screenwidth() // 2) - (root.winfo_width() // 2)
    y = (root.winfo_screenheight() // 2) - (root.winfo_height() // 2)
    root.geometry(f"+{x}+{y}")

    try:
        root.mainloop()
    except KeyboardInterrupt:
        root.quit()


if __name__ == "__main__":
    main()