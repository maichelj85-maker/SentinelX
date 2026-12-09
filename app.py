import customtkinter as ctk
from tkinter import filedialog
from matplotlib.figure import Figure
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from core.config import APP_NAME, APP_VERSION, COLORS
from core.database import (
    initialize_database,
    get_scan_statistics,
    get_recent_scans
)
from core.scan_manager import (
    store_url_result,
    store_email_result,
    store_file_result
)

from modules.url_scanner import scan_url
from modules.email_scanner import analyze_email
from modules.file_scanner import scan_file
from modules.threat_intel import (
    check_url_reputation,
    check_file_hash
)

from reports.report_generator import generate_scan_report


ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class SentinelX(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title(f"{APP_NAME} | Cybersecurity Platform")
        self.geometry("1250x800")
        self.minsize(1050, 700)
        self.configure(fg_color=COLORS["background"])

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.last_scan_result = None
        self.last_scan_type = None
        self.last_vt_result = None
        self.export_button = None

        initialize_database()

        self.create_sidebar()
        self.create_main_area()
        self.show_dashboard()

    # ================= SIDEBAR =================

    def create_sidebar(self):

        self.sidebar = ctk.CTkFrame(
            self,
            width=235,
            corner_radius=0,
            fg_color=COLORS["sidebar"]
        )

        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        ctk.CTkLabel(
            self.sidebar,
            text="SENTINELX",
            font=("Arial", 27, "bold"),
            text_color=COLORS["accent"]
        ).pack(pady=(30, 5))

        ctk.CTkLabel(
            self.sidebar,
            text="CYBERSECURITY PLATFORM",
            font=("Arial", 9),
            text_color=COLORS["secondary"]
        ).pack(pady=(0, 35))

        navigation = [
            ("Dashboard", self.show_dashboard),
            ("URL Scanner", self.show_url_scanner),
            ("Email Scanner", self.show_email_scanner),
            ("File Scanner", self.show_file_scanner),
            ("Reports", self.show_reports)
        ]

        for name, command in navigation:

            ctk.CTkButton(
                self.sidebar,
                text=name,
                command=command,
                height=45,
                anchor="w",
                corner_radius=8,
                fg_color="transparent",
                hover_color=COLORS["card"],
                text_color=COLORS["text"],
                font=("Arial", 14)
            ).pack(fill="x", padx=15, pady=5)

        ctk.CTkLabel(
            self.sidebar,
            text="SYSTEM STATUS: ONLINE",
            font=("Arial", 10, "bold"),
            text_color=COLORS["success"]
        ).pack(side="bottom", pady=(5, 8))

        ctk.CTkLabel(
            self.sidebar,
            text=f"Version {APP_VERSION}",
            text_color=COLORS["secondary"],
            font=("Arial", 10)
        ).pack(side="bottom", pady=(5, 15))

    # ================= MAIN AREA =================

    def create_main_area(self):

        self.main = ctk.CTkFrame(
            self,
            corner_radius=0,
            fg_color=COLORS["background"]
        )

        self.main.grid(row=0, column=1, sticky="nsew")
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(1, weight=1)

        self.header = ctk.CTkFrame(
            self.main,
            height=75,
            fg_color=COLORS["sidebar"],
            corner_radius=0
        )

        self.header.grid(row=0, column=0, sticky="ew")
        self.header.grid_propagate(False)

        self.page_title = ctk.CTkLabel(
            self.header,
            text="Dashboard",
            font=("Arial", 22, "bold"),
            text_color=COLORS["text"]
        )

        self.page_title.pack(
            side="left",
            padx=30,
            pady=20
        )

        self.content = ctk.CTkScrollableFrame(
            self.main,
            fg_color="transparent",
            scrollbar_button_color=COLORS["primary"],
            scrollbar_button_hover_color=COLORS["accent"]
        )

        self.content.grid(
            row=1,
            column=0,
            sticky="nsew",
            padx=25,
            pady=25
        )

        self.content.grid_columnconfigure(
            (0, 1, 2),
            weight=1
        )
    def clear_content(self):

        for widget in self.content.winfo_children():
            widget.destroy()

        self.content.grid_rowconfigure(0, weight=0)
        self.content.grid_rowconfigure(1, weight=0)
        self.content.grid_rowconfigure(2, weight=0)

    def set_page(self, title):

        self.page_title.configure(text=title)
        self.clear_content()

        self.export_button = None
        self.last_scan_result = None
        self.last_scan_type = None
        self.last_vt_result = None

    # ================= EXPORT PDF =================

    def create_export_button(self, row=4):

        self.export_button = ctk.CTkButton(
            self.content,
            text="EXPORT PDF REPORT",
            height=45,
            fg_color=COLORS["success"],
            hover_color="#059669",
            text_color="white",
            font=("Arial", 14, "bold"),
            command=self.export_current_report,
            state="disabled"
        )

        self.export_button.grid(
            row=row,
            column=0,
            columnspan=3,
            sticky="ew",
            pady=8
        )

    def export_current_report(self):

        if not self.last_scan_result:
            return

        try:

            output_path = generate_scan_report(
                scan_result=self.last_scan_result,
                scan_type=self.last_scan_type,
                virustotal=self.last_vt_result
            )

            self.export_button.configure(
                text="PDF REPORT EXPORTED"
            )

            print(f"Report saved: {output_path}")

            self.last_export_path = output_path

        except Exception as error:

            self.export_button.configure(
                text="EXPORT FAILED"
            )

            print(f"PDF Export Error: {error}")

    # ================= DASHBOARD =================

    def create_card(self, title, value, subtitle, column):

        card = ctk.CTkFrame(
            self.content,
            fg_color=COLORS["card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"]
        )

        card.grid(
            row=0,
            column=column,
            padx=10,
            pady=10,
            sticky="nsew"
        )

        ctk.CTkLabel(
            card,
            text=title,
            text_color=COLORS["secondary"],
            font=("Arial", 13)
        ).pack(anchor="w", padx=18, pady=(20, 8))

        ctk.CTkLabel(
            card,
            text=str(value),
            text_color=COLORS["accent"],
            font=("Arial", 30, "bold")
        ).pack(anchor="w", padx=18)

        ctk.CTkLabel(
            card,
            text=subtitle,
            text_color=COLORS["secondary"],
            font=("Arial", 11)
        ).pack(anchor="w", padx=18, pady=(5, 20))

    def show_dashboard(self):

        self.set_page("Security Dashboard")

        stats = get_scan_statistics()

        # ================= STATISTICS CARDS =================

        self.create_card(
            "TOTAL SCANS",
            stats["total"],
            "Recorded security scans",
            0
        )

        self.create_card(
            "HIGH RISK",
            stats["high"],
            "High risk findings",
            1
        )

        self.create_card(
            "MEDIUM RISK",
            stats["medium"],
            "Medium risk findings",
            2
        )

        self.create_card(
            "LOW RISK",
            stats["low"],
            "Low risk findings",
            0
        )

        # ================= CHARTS CONTAINER =================

        charts_frame = ctk.CTkFrame(
            self.content,
            fg_color="transparent"
        )

        charts_frame.grid(
            row=1,
            column=0,
            columnspan=3,
            sticky="nsew",
            padx=10,
            pady=10
        )

        charts_frame.grid_columnconfigure(0, weight=1)
        charts_frame.grid_columnconfigure(1, weight=1)

        # ================= RISK DISTRIBUTION =================

        risk_frame = ctk.CTkFrame(
            charts_frame,
            fg_color=COLORS["card"],
            corner_radius=12
        )

        risk_frame.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=8,
            pady=8
        )

        ctk.CTkLabel(
            risk_frame,
            text="RISK DISTRIBUTION",
            font=("Arial", 17, "bold"),
            text_color=COLORS["accent"]
        ).pack(pady=12)

        risk_figure = Figure(
            figsize=(4, 3),
            dpi=100,
            facecolor=COLORS["card"]
        )

        risk_ax = risk_figure.add_subplot(111)

        risk_values = [
            stats["high"],
            stats["medium"],
            stats["low"]
        ]

        risk_labels = [
            "High",
            "Medium",
            "Low"
        ]

        if sum(risk_values) > 0:
            risk_ax.pie(
    risk_values,
    labels=risk_labels,
    autopct="%1.1f%%",
    startangle=90,
    colors=["#2563EB", "#3B82F6", "#60A5FA"],
    textprops={"color": "white", "fontsize": 11},
    wedgeprops={"edgecolor": COLORS["card"], "linewidth": 2}
)

        else:

            risk_ax.text(
                0.5,
                0.5,
                "No Scan Data",
                ha="center",
                va="center",
                color="white"
            )

        risk_ax.set_facecolor(COLORS["card"])

        risk_figure.tight_layout()

        risk_canvas = FigureCanvasTkAgg(
            risk_figure,
            master=risk_frame
        )

        risk_canvas.draw()

        risk_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        # ================= SCAN STATISTICS =================

        stats_frame = ctk.CTkFrame(
            charts_frame,
            fg_color=COLORS["card"],
            corner_radius=12
        )

        stats_frame.grid(
            row=0,
            column=1,
            sticky="nsew",
            padx=8,
            pady=8
        )

        ctk.CTkLabel(
            stats_frame,
            text="SCAN STATISTICS",
            font=("Arial", 17, "bold"),
            text_color=COLORS["accent"]
        ).pack(pady=12)

        records = get_recent_scans(1000)

        scan_types = {
            "URL": 0,
            "EMAIL": 0,
            "FILE": 0
        }

        for record in records:

            scan_type = record["scan_type"]

            if scan_type in scan_types:
                scan_types[scan_type] += 1

        stats_figure = Figure(
            figsize=(4, 3),
            dpi=100,
            facecolor=COLORS["card"]
        )

        stats_ax = stats_figure.add_subplot(111)

        bars = stats_ax.bar(
            list(scan_types.keys()),
            list(scan_types.values())
        )

        stats_ax.set_ylabel(
            "Number of Scans",
            color="white"
        )

        stats_ax.tick_params(
            colors="white"
        )

        stats_ax.set_facecolor(COLORS["card"])

        stats_ax.bar_label(bars, padding=3, color="white")

        stats_figure.tight_layout()

        stats_canvas = FigureCanvasTkAgg(
            stats_figure,
            master=stats_frame
        )

        stats_canvas.draw()

        stats_canvas.get_tk_widget().pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        # ================= RECENT SCANS =================

        recent = ctk.CTkFrame(
            self.content,
            fg_color=COLORS["card"],
            corner_radius=12
        )

        recent.grid(
            row=2,
            column=0,
            columnspan=3,
            sticky="nsew",
            padx=10,
            pady=15
        )

        ctk.CTkLabel(
            recent,
            text="RECENT SECURITY SCANS",
            font=("Arial", 18, "bold"),
            text_color=COLORS["accent"]
        ).pack(
            anchor="w",
            padx=20,
            pady=15
        )

        recent_records = get_recent_scans(8)

        if not recent_records:

            ctk.CTkLabel(
                recent,
                text="No scans recorded yet.",
                text_color=COLORS["secondary"]
            ).pack(
                anchor="w",
                padx=20,
                pady=10
            )

        for record in recent_records:

            line = (
                f"#{record['id']}  |  "
                f"{record['scan_type']}  |  "
                f"{record['target']}  |  "
                f"{record['risk_level']}  |  "
                f"{record['risk_score']}/100"
            )

            ctk.CTkLabel(
                recent,
                text=line,
                text_color=COLORS["text"],
                font=("Consolas", 11),
                anchor="w"
            ).pack(
                fill="x",
                padx=20,
                pady=5
            )

    # ================= RESULT DISPLAY =================

    def create_result_box(self, row=3):

        result_box = ctk.CTkTextbox(
            self.content,
            height=280,
            fg_color=COLORS["card"],
            text_color=COLORS["text"],
            font=("Consolas", 12),
            border_width=1,
            border_color=COLORS["border"]
        )

        result_box.grid(
            row=row,
            column=0,
            columnspan=3,
            sticky="nsew",
            pady=15
        )

        return result_box

    def show_result(self, result_box, title, result):

        result_box.delete("1.0", "end")

        result_box.insert(
            "end",
            f"{title}\n"
            f"{'=' * 45}\n\n"
        )

        for key, value in result.items():

            if key == "findings":

                result_box.insert(
                    "end",
                    "\nSECURITY FINDINGS\n"
                )

                result_box.insert(
                    "end",
                    "-" * 35 + "\n"
                )

                for finding in value:
                    result_box.insert(
                        "end",
                        f"- {finding}\n"
                    )

            elif key == "urls":

                result_box.insert(
                    "end",
                    "\nDETECTED URLS\n"
                )

                for url in value:
                    result_box.insert(
                        "end",
                        f"- {url}\n"
                    )

            else:

                result_box.insert(
                    "end",
                    f"{key.replace('_', ' ').title()}: {value}\n"
                )

    # ================= VIRUSTOTAL =================

    def show_virustotal_result(self, result_box, result):

        result_box.insert(
            "end",
            "\n\nVIRUSTOTAL THREAT INTELLIGENCE\n"
        )

        result_box.insert("end", "=" * 45 + "\n")

        if not result.get("available", False):

            result_box.insert(
                "end",
                result.get("message", "VirusTotal report unavailable.") + "\n"
            )
            return

        stats = result.get("stats", result)

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        result_box.insert(
            "end",
            f"Malicious: {malicious}\n"
            f"Suspicious: {suspicious}\n"
            f"Harmless: {harmless}\n"
            f"Undetected: {undetected}\n"
            f"Reputation: {result.get('reputation', 0)}\n"
            f"Report: {result.get('report_url', 'Not available')}\n"
        )

    # ================= URL SCANNER =================

    def show_url_scanner(self):

        self.set_page("URL Security Scanner")

        ctk.CTkLabel(
            self.content,
            text="Enter website URL to analyze",
            font=("Arial", 16, "bold"),
            text_color=COLORS["text"]
        ).grid(
            row=0,
            column=0,
            columnspan=3,
            sticky="w",
            padx=10,
            pady=10
        )

        url_input = ctk.CTkEntry(
            self.content,
            placeholder_text="https://example.com",
            height=45,
            font=("Arial", 14)
        )

        url_input.grid(
            row=1,
            column=0,
            columnspan=3,
            sticky="ew",
            padx=10,
            pady=10
        )

        result_box = self.create_result_box(row=4)
        self.create_export_button(row=5)

        def run_scan():

            url = url_input.get().strip()

            result_box.delete("1.0", "end")

            self.export_button.configure(
                state="disabled",
                text="EXPORT PDF REPORT"
            )

            if not url:
                result_box.insert("end", "Please enter a URL.")
                return

            result_box.insert(
                "end",
                "Running local security analysis...\n"
            )

            self.update_idletasks()

            try:
                result = scan_url(url)

                store_url_result(result)

                self.last_scan_result = result
                self.last_scan_type = "URL"
                self.last_vt_result = None

                self.show_result(
                    result_box,
                    "SENTINELX URL SCAN REPORT",
                    result
                )

                result_box.insert(
                    "end",
                    "\nQuerying VirusTotal...\n"
                )

                self.update_idletasks()

                try:
                    vt_result = check_url_reputation(
                        result["target"]
                    )

                    self.last_vt_result = vt_result

                    self.show_virustotal_result(
                        result_box,
                        vt_result
                    )

                except Exception as vt_error:
                    self.last_vt_result = {
                        "available": False,
                        "message": str(vt_error)
                    }

                    result_box.insert(
                        "end",
                        f"\nVirusTotal lookup failed: {vt_error}\n"
                    )

                self.export_button.configure(state="normal")

            except Exception as error:
                result_box.delete("1.0", "end")
                result_box.insert(
                    "end",
                    f"Scan Error: {error}"
                )

        # START SCAN BUTTON
        ctk.CTkButton(
            self.content,
            text="START URL SCAN",
            command=run_scan,
            width=220,
            height=45,
            font=("Arial", 14, "bold"),
            fg_color=COLORS["primary"]
        ).grid(
            row=2,
            column=0,
            padx=10,
            pady=15,
            sticky="w"
        )
    # ================= END PART ONE =================
    # ================= EMAIL SCANNER =================

    def show_email_scanner(self):

        self.set_page("Email Security Scanner")

        ctk.CTkLabel(
            self.content,
            text="EMAIL SECURITY SCANNER",
            font=("Arial", 22, "bold"),
            text_color=COLORS["accent"]
        ).grid(
            row=0, column=0, padx=20, pady=15, sticky="w"
        )

        ctk.CTkLabel(
            self.content,
            text="Sender Email Address",
            text_color=COLORS["text"]
        ).grid(
            row=1, column=0, padx=20, pady=5, sticky="w"
        )

        sender_input = ctk.CTkEntry(
            self.content,
            placeholder_text="example@email.com",
            width=500
        )
        sender_input.grid(
            row=2, column=0, padx=20, pady=5, sticky="w"
        )

        ctk.CTkLabel(
            self.content,
            text="Email Subject",
            text_color=COLORS["text"]
        ).grid(
            row=3, column=0, padx=20, pady=5, sticky="w"
        )

        subject_input = ctk.CTkEntry(
            self.content,
            placeholder_text="Enter email subject",
            width=500
        )
        subject_input.grid(
            row=4, column=0, padx=20, pady=5, sticky="w"
        )

        ctk.CTkLabel(
            self.content,
            text="Email Body",
            text_color=COLORS["text"]
        ).grid(
            row=5, column=0, padx=20, pady=5, sticky="w"
        )

        body_input = ctk.CTkTextbox(
            self.content,
            width=700,
            height=150
        )
        body_input.grid(
            row=6, column=0, padx=20, pady=5, sticky="w"
        )

        ctk.CTkButton(
            self.content,
            text="START EMAIL SCAN",
            command=lambda: run_scan(),
            width=220,
            height=45,
            fg_color=COLORS["primary"]
        ).grid(
            row=7, column=0, padx=20, pady=15, sticky="w"
        )

        result_box = self.create_result_box(row=8)
        self.create_export_button(row=9)

        def run_scan():

            sender = sender_input.get().strip()
            subject = subject_input.get().strip()
            body = body_input.get("1.0", "end").strip()

            result_box.delete("1.0", "end")

            self.export_button.configure(
                state="disabled",
                text="EXPORT PDF REPORT"
            )

            self.last_vt_result = None

            try:
                # LOCAL EMAIL ANALYSIS
                result_box.insert(
                    "end",
                    "Running local email security analysis...\n"
                )

                self.update_idletasks()

                result = analyze_email(sender, subject, body)

                store_email_result(result)

                self.last_scan_result = result
                self.last_scan_type = "EMAIL"

                self.show_result(
                    result_box,
                    "SENTINELX EMAIL SCAN REPORT",
                    result
                )

                # VIRUSTOTAL URL ANALYSIS
                urls = result.get("urls", [])

                result_box.insert(
                    "end",
                    "\n\nVIRUSTOTAL THREAT INTELLIGENCE\n"
                )
                result_box.insert("end", "=" * 45 + "\n")

                if not urls:

                    vt_summary = {
                        "available": False,
                        "message": "No URLs found in this email."
                    }

                    result_box.insert(
                        "end",
                        "No URLs found. VirusTotal URL analysis skipped.\n"
                    )

                else:

                    totals = {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": 0
                    }

                    successful_reports = []
                    failed_reports = []

                    for index, url in enumerate(urls, start=1):

                        result_box.insert(
                            "end",
                            f"\nURL {index}: {url}\n"
                        )

                        result_box.insert(
                            "end",
                            "Checking VirusTotal...\n"
                        )

                        self.update_idletasks()

                        try:
                            vt_result = check_url_reputation(url)

                            if vt_result.get("available"):

                                stats = vt_result.get(
                                    "stats", vt_result
                                )

                                for key in totals:
                                    totals[key] += stats.get(key, 0)

                                successful_reports.append(vt_result)

                                result_box.insert(
                                    "end",
                                    f"Malicious: {stats.get('malicious', 0)}\n"
                                    f"Suspicious: {stats.get('suspicious', 0)}\n"
                                    f"Harmless: {stats.get('harmless', 0)}\n"
                                    f"Undetected: {stats.get('undetected', 0)}\n"
                                    f"Report: {vt_result.get('report_url', 'Not available')}\n"
                                )

                            else:

                                message = vt_result.get(
                                    "message",
                                    "Report unavailable."
                                )

                                failed_reports.append(message)

                                result_box.insert(
                                    "end",
                                    f"Report unavailable: {message}\n"
                                )

                        except Exception as error:

                            failed_reports.append(str(error))

                            result_box.insert(
                                "end",
                                f"VirusTotal error: {error}\n"
                            )

                    if successful_reports:

                        first_report = successful_reports[0]

                        vt_summary = {
                            "available": True,
                            "stats": totals,
                            **totals,
                            "reputation": first_report.get(
                                "reputation", 0
                            ),
                            "report_url": first_report.get(
                                "report_url", "See individual URL reports"
                            ),
                            "url_reports": successful_reports
                        }

                        result_box.insert(
                            "end",
                            "\nCOMBINED VIRUSTOTAL RESULTS\n"
                        )
                        result_box.insert("end", "-" * 35 + "\n")

                        for key, value in totals.items():
                            result_box.insert(
                                "end",
                                f"{key.capitalize()}: {value}\n"
                            )

                        if failed_reports:
                            result_box.insert(
                                "end",
                                f"\nUnavailable reports: {len(failed_reports)}\n"
                            )

                    else:

                        vt_summary = {
                            "available": False,
                            "message": (
                                "No existing VirusTotal reports were available. "
                                + "; ".join(failed_reports)
                            )
                        }

                self.last_vt_result = vt_summary

                self.export_button.configure(
                    state="normal"
                )

            except Exception as error:

                result_box.insert(
                    "end",
                    f"\nEmail Scan Error: {error}\n"
                )

                self.export_button.configure(
                    state="disabled"
                )
    def show_file_scanner(self):
        self.set_page("File Security Scanner")

        ctk.CTkLabel(
            self.content,
            text="FILE SECURITY SCANNER",
            font=("Arial", 22, "bold")
        ).grid(row=0, column=0, padx=20, pady=15, sticky="w")

        ctk.CTkLabel(
            self.content,
            text="Select a file to analyze"
        ).grid(row=1, column=0, padx=20, pady=5, sticky="w")

        selected_file = ctk.CTkEntry(
            self.content,
            width=450,
            placeholder_text="Choose a file..."
        )
        selected_file.grid(
            row=2,
            column=0,
            padx=20,
            pady=5,
            sticky="w"
        )

        result_box = self.create_result_box(row=4)
        self.create_export_button(row=5)

        def browse_file():
            file_path = filedialog.askopenfilename()

            if file_path:
                selected_file.delete(0, "end")
                selected_file.insert(0, file_path)

        def run_scan():
            file_path = selected_file.get().strip()

            result_box.delete("1.0", "end")

            self.export_button.configure(
                state="disabled",
                text="EXPORT PDF REPORT"
            )

            if not file_path:
                result_box.insert(
                    "end",
                    "Please select a file first."
                )
                return

            try:
                result = scan_file(file_path)

                store_file_result(result)

                self.last_scan_result = result
                self.last_scan_type = "FILE"
                self.last_vt_result = None

                self.show_result(
                    result_box,
                    "SENTINELX FILE SCAN REPORT",
                    result
                )

                # VirusTotal hash lookup
                try:
                    vt_result = check_file_hash(result["sha256"])

                    self.last_vt_result = vt_result

                    self.show_virustotal_result(
                        result_box,
                        vt_result
                    )

                except Exception as vt_error:
                    self.last_vt_result = {
                        "available": False,
                        "message": str(vt_error)
                    }

                    result_box.insert(
                        "end",
                        "\n\nVIRUSTOTAL LOOKUP FAILED\n"
                        f"{vt_error}\n"
                    )

                self.export_button.configure(state="normal")

            except Exception as error:
                result_box.delete("1.0", "end")
                result_box.insert(
                    "end",
                    f"File Scan Error: {error}"
                )

        ctk.CTkButton(
            self.content,
            text="BROWSE FILE",
            command=browse_file,
            width=150
        ).grid(
            row=2,
            column=1,
            padx=10,
            pady=5
        )

        ctk.CTkButton(
            self.content,
            text="START FILE SCAN",
            command=run_scan,
            width=200,
            height=40
        ).grid(
            row=3,
            column=0,
            padx=20,
            pady=15,
            sticky="w"
        )


    # ================= SECURITY REPORTS =================

    def show_reports(self):
        self.set_page("Security Reports")

        records = get_recent_scans(100)

        ctk.CTkLabel(
            self.content,
            text="SECURITY SCAN HISTORY",
            font=("Arial", 22, "bold")
        ).grid(
            row=0,
            column=0,
            padx=20,
            pady=15,
            sticky="w"
        )

        ctk.CTkLabel(
            self.content,
            text=f"Total Records: {len(records)}",
            font=("Arial", 14)
        ).grid(
            row=0,
            column=1,
            padx=20,
            pady=15,
            sticky="e"
        )

        report_box = self.create_result_box(row=1)

        if not records:
            report_box.insert(
                "end",
                "No security scans have been recorded yet."
            )
            return

        for record in records:
            report_box.insert("end", "\n" + "=" * 55 + "\n")

            report_box.insert(
                "end",
                f"Scan ID: {record[0]}\n"
            )

            report_box.insert(
                "end",
                f"Target: {record[1]}\n"
            )

            report_box.insert(
                "end",
                f"Scan Type: {record[2]}\n"
            )

            report_box.insert(
                "end",
                f"Risk Level: {record[3]}\n"
            )

            report_box.insert(
                "end",
                f"Risk Score: {record[4]}\n"
            )

            report_box.insert(
                "end",
                f"Scan Date: {record[5]}\n"
            )


# ================= APPLICATION LAUNCHER =================

if __name__ == "__main__":

    app = SentinelX()
    app.mainloop()