"""
Dependencias:
    pip install customtkinter

Uso:
    python m3u_safeguard.py
"""

import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk
import threading
import re
import os
import datetime
from urllib.parse import urlparse
from pathlib import Path


# ─────────────────────────────────────────────────────────────
# CONSTANTES DE CONFIGURACIÓN DEL ANALIZADOR
# ─────────────────────────────────────────────────────────────

MAX_LINE_LENGTH      = 1024          # Límite seguro de bytes por línea
ALLOWED_PROTOCOLS    = ("http://", "https://", "rtmp://", "rtsp://")
DANGEROUS_PROTOCOLS  = ("file:///", "file://", "ftp://", "smb://",
                         "data:", "javascript:", "vbscript:")

# Patrones para detección de inyección de comandos en directivas #EXTINF
INJECTION_PATTERNS = [
    (r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]',   "Carácter de control no imprimible"),
    (r'\\[nrtbf\\]',                           "Secuencia de escape sospechosa"),
    (r'"[^"]*$',                               "Comilla doble no cerrada (posible exploit de parser)"),
    (r"'[^']*$",                               "Comilla simple no cerrada"),
    (r';[\s]*(rm|del|format|shutdown|reboot)', "Comando del sistema incrustado"),
    (r'\|\s*(bash|sh|cmd|powershell|exec)',    "Pipe a shell sospechoso"),
    (r'`[^`]+`',                               "Sustitución de comandos (backtick injection)"),
    (r'\$\([^)]+\)',                           "Sustitución de comandos bash"),
    (r'%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}', "Cadena URL-encoded excesiva"),
    (r'<script',                               "Bloque <script> (XSS)"),
    (r'<!--.*-->',                             "Comentario HTML incrustado"),
]

# Patrones de rutas locales peligrosas
LOCAL_PATH_PATTERNS = [
    (r'^[A-Za-z]:\\',              "Ruta absoluta Windows (C:\\...)"),
    (r'^/[a-z]',                   "Ruta absoluta Unix (/etc/..., /home/...)"),
    (r'\.\./\.\.',                 "Path traversal (../../)"),
    (r'%2e%2e',                    "Path traversal URL-encoded (%2e%2e)"),
]

# ─────────────────────────────────────────────────────────────
# PALETA DE COLORES (TEMA OSCURO TIPO TERMINAL)
# ─────────────────────────────────────────────────────────────

COLORS = {
    "bg_main":    "#0d1117",
    "bg_panel":   "#161b22",
    "bg_card":    "#1c2128",
    "bg_input":   "#0d1117",
    "accent":     "#00d4ff",
    "accent2":    "#7c3aed",
    "safe":       "#22c55e",
    "warn":       "#f59e0b",
    "danger":     "#ef4444",
    "neutral":    "#64748b",
    "text":       "#e2e8f0",
    "text_dim":   "#94a3b8",
    "border":     "#30363d",
    "log_bg":     "#010409",
    "log_text":   "#00ff88",
    "log_warn":   "#f59e0b",
    "log_danger": "#ff4444",
    "log_info":   "#00d4ff",
    "log_dim":    "#475569",
}


# ─────────────────────────────────────────────────────────────
# MOTOR DE ANÁLISIS DE SEGURIDAD
# ─────────────────────────────────────────────────────────────

class SecurityIssue:
    """Representa un hallazgo de seguridad individual."""
    CRITICAL = "CRÍTICO"
    WARNING  = "ADVERTENCIA"
    INFO     = "INFO"

    def __init__(self, line_num: int, line: str, severity: str, category: str, detail: str):
        self.line_num = line_num
        self.line     = line.strip()[:200]   # Truncar para el reporte
        self.severity = severity
        self.category = category
        self.detail   = detail

    def __str__(self):
        return (f"[{self.severity}] Línea {self.line_num} | "
                f"{self.category}: {self.detail}")


class M3UAnalyzer:
    """
    Motor de análisis estático de seguridad para archivos .m3u / .m3u8.
    Realiza detección de:
        - Desbordamiento de búfer (líneas largas)
        - Protocolos no permitidos / rutas locales
        - Inyecciones de comandos en directivas EXTINF
        - Estructura malformada del archivo
    """

    def __init__(self, filepath: str, log_callback, progress_callback, done_callback):
        self.filepath          = filepath
        self.log               = log_callback       # función(msg, tag)
        self.progress          = progress_callback  # función(0..100)
        self.done              = done_callback       # función(results_dict)
        self.issues: list[SecurityIssue] = []
        self.stats = {
            "total_lines":    0,
            "url_lines":      0,
            "extinf_lines":   0,
            "safe_lines":     0,
            "warnings":       0,
            "criticals":      0,
            "channels_found": 0,
        }

    # ── Punto de entrada ──────────────────────────────────────
    def run(self):
        self.log("═" * 60, "dim")
        self.log(f"  INICIO DE ANÁLISIS: {os.path.basename(self.filepath)}", "info")
        self.log(f"  Fecha/Hora: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "dim")
        self.log("═" * 60, "dim")

        try:
            file_size = os.path.getsize(self.filepath)
            self.log(f"  Tamaño del archivo: {file_size:,} bytes", "info")

            # Intentar detectar encoding
            encoding = self._detect_encoding()
            self.log(f"  Encoding detectado: {encoding}", "info")
            self.log("", "dim")

            with open(self.filepath, "r", encoding=encoding, errors="replace") as f:
                lines = f.readlines()

            total = len(lines)
            self.stats["total_lines"] = total
            self.log(f"  Total de líneas a analizar: {total}", "info")
            self.log("─" * 60, "dim")

            # Verificar cabecera M3U
            self._check_header(lines)

            # Analizar línea por línea
            for i, line in enumerate(lines):
                pct = int((i + 1) / total * 100)
                self.progress(pct)
                self._analyze_line(i + 1, line, lines, i)

            self.log("", "dim")
            self.log("─" * 60, "dim")
            self._print_summary()
            self.done(self._build_results())

        except PermissionError:
            self.log("  [ERROR] Sin permiso para leer el archivo.", "danger")
            self.done(None)
        except UnicodeDecodeError as e:
            self.log(f"  [ERROR] Fallo de decodificación: {e}", "danger")
            self.done(None)
        except Exception as e:
            self.log(f"  [ERROR] Error inesperado: {e}", "danger")
            self.done(None)

    # ── Detección de encoding ─────────────────────────────────
    def _detect_encoding(self) -> str:
        encodings = ["utf-8", "utf-8-sig", "latin-1", "cp1252"]
        for enc in encodings:
            try:
                with open(self.filepath, "r", encoding=enc) as f:
                    f.read(4096)
                return enc
            except (UnicodeDecodeError, ValueError):
                continue
        return "utf-8"

    # ── Verificar cabecera ────────────────────────────────────
    def _check_header(self, lines: list[str]):
        if not lines:
            self._add_issue(0, "", SecurityIssue.CRITICAL, "Estructura", "Archivo vacío")
            return
        first = lines[0].strip()
        if not first.startswith("#EXTM3U"):
            self._add_issue(1, first, SecurityIssue.WARNING,
                            "Cabecera", "Falta '#EXTM3U' al inicio. El archivo puede no ser M3U válido.")
        else:
            self.log("  ✓ Cabecera #EXTM3U detectada correctamente", "safe")

    # ── Análisis por línea ────────────────────────────────────
    def _analyze_line(self, line_num: int, line: str, all_lines: list, idx: int):
        stripped = line.rstrip("\n\r")
        raw      = line.rstrip("\n\r")

        # 1) Control de longitud → Buffer Overflow
        if len(raw) > MAX_LINE_LENGTH:
            self._add_issue(line_num, raw, SecurityIssue.CRITICAL,
                            "Buffer Overflow",
                            f"Línea de {len(raw)} chars supera el límite seguro de {MAX_LINE_LENGTH}. "
                            f"Posible payload de desbordamiento.")
            return  # No seguir analizando línea anómala

        # 2) Líneas vacías o comentarios genéricos → skip
        if not stripped or (stripped.startswith("#") and not stripped.startswith("#EXTINF")):
            return

        # 3) Directivas #EXTINF
        if stripped.startswith("#EXTINF"):
            self.stats["extinf_lines"] += 1
            self.stats["channels_found"] += 1
            self._check_extinf(line_num, stripped)
            return

        # 4) URLs / rutas de stream
        if any(stripped.startswith(p) for p in ALLOWED_PROTOCOLS):
            self.stats["url_lines"] += 1
            self._check_url(line_num, stripped)
            return

        # 5) Detectar protocolos peligrosos explícitos
        for proto in DANGEROUS_PROTOCOLS:
            if stripped.lower().startswith(proto):
                self._add_issue(line_num, stripped, SecurityIssue.CRITICAL,
                                "Protocolo Peligroso",
                                f"Protocolo '{proto}' detectado. Puede exponer el sistema de archivos local.")
                return

        # 6) Rutas locales sin protocolo
        for pattern, desc in LOCAL_PATH_PATTERNS:
            if re.search(pattern, stripped, re.IGNORECASE):
                self._add_issue(line_num, stripped, SecurityIssue.CRITICAL,
                                "Ruta Local", f"{desc} — podría leer archivos del sistema.")
                return

        # 7) Línea no reconocida (no es protocolo válido, no es directiva conocida)
        if stripped and not stripped.startswith("#"):
            self._add_issue(line_num, stripped, SecurityIssue.WARNING,
                            "Protocolo Desconocido",
                            f"La línea no usa protocolo permitido ni es directiva M3U válida.")

    # ── Validación de directiva #EXTINF ──────────────────────
    def _check_extinf(self, line_num: int, line: str):
        # Verificar estructura básica: #EXTINF:<duración>,<título>
        if "," not in line:
            self._add_issue(line_num, line, SecurityIssue.WARNING,
                            "EXTINF Malformado", "Falta la coma separadora en #EXTINF.")

        # Buscar patrones de inyección de comandos
        for pattern, description in INJECTION_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                self._add_issue(line_num, line, SecurityIssue.CRITICAL,
                                "Inyección de Comandos", description)
                return  # Un hallazgo por línea es suficiente

        # Verificar atributos sospechosos (tvg-logo con rutas locales, etc.)
        logo_match = re.search(r'tvg-logo="([^"]*)"', line, re.IGNORECASE)
        if logo_match:
            logo_url = logo_match.group(1)
            for proto in DANGEROUS_PROTOCOLS:
                if logo_url.lower().startswith(proto):
                    self._add_issue(line_num, line, SecurityIssue.WARNING,
                                    "Logo Sospechoso",
                                    f"tvg-logo usa protocolo '{proto}' potencialmente peligroso.")

    # ── Validación de URL ─────────────────────────────────────
    def _check_url(self, line_num: int, url: str):
        try:
            parsed = urlparse(url)

            # Hostname vacío
            if not parsed.hostname:
                self._add_issue(line_num, url, SecurityIssue.WARNING,
                                "URL Malformada", "No se pudo extraer hostname de la URL.")
                return

            # IPs privadas / loopback como posible exfiltración
            host = parsed.hostname.lower()
            private_ranges = ["127.", "192.168.", "10.", "172.16.", "172.17.",
                              "172.18.", "172.19.", "172.20.", "172.21.", "172.22.",
                              "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
                              "172.28.", "172.29.", "172.30.", "172.31.", "0.0.0.0",
                              "localhost", "::1"]
            for prv in private_ranges:
                if host.startswith(prv) or host == prv:
                    self._add_issue(line_num, url, SecurityIssue.WARNING,
                                    "IP Privada/Loopback",
                                    f"URL apunta a '{host}'. Podría ser redirección a red interna.")
                    return

            # Puertos inusuales
            if parsed.port and parsed.port not in (80, 443, 1935, 554, 8080, 8443, 4953, 8888):
                self._add_issue(line_num, url, SecurityIssue.WARNING,
                                "Puerto Inusual",
                                f"Puerto {parsed.port} fuera de los estándar para streaming.")
                return

            # URL con credenciales incrustadas (user:pass@host)
            if parsed.username or parsed.password:
                self._add_issue(line_num, url, SecurityIssue.WARNING,
                                "Credenciales en URL",
                                "La URL contiene usuario/contraseña en texto plano.")
                return

            # Si llega aquí, URL aparentemente segura
            self.stats["safe_lines"] += 1

        except Exception:
            self._add_issue(line_num, url, SecurityIssue.WARNING,
                            "URL Inválida", "No se pudo parsear la URL correctamente.")

    # ── Registrar hallazgo ────────────────────────────────────
    def _add_issue(self, line_num: int, line: str, severity: str, category: str, detail: str):
        issue = SecurityIssue(line_num, line, severity, category, detail)
        self.issues.append(issue)

        if severity == SecurityIssue.CRITICAL:
            self.stats["criticals"] += 1
            tag = "danger"
            icon = "🔴"
        else:
            self.stats["warnings"] += 1
            tag = "warn"
            icon = "🟡"

        self.log(f"  {icon} [{severity}] Línea {line_num} | {category}", tag)
        self.log(f"       → {detail}", tag)
        preview = line[:80] + ("…" if len(line) > 80 else "")
        self.log(f"       Contenido: {preview}", "dim")

    # ── Resumen final en consola ──────────────────────────────
    def _print_summary(self):
        s = self.stats
        self.log("═" * 60, "dim")
        self.log("  RESUMEN DEL ANÁLISIS", "info")
        self.log("═" * 60, "dim")
        self.log(f"  📄 Líneas totales analizadas : {s['total_lines']}", "info")
        self.log(f"  📡 Canales detectados        : {s['channels_found']}", "info")
        self.log(f"  🔗 URLs de stream analizadas : {s['url_lines']}", "info")
        self.log(f"  ✅ URLs aparentemente seguras: {s['safe_lines']}", "safe")
        self.log(f"  🟡 Advertencias              : {s['warnings']}", "warn")
        self.log(f"  🔴 Amenazas críticas         : {s['criticals']}", "danger")
        self.log("─" * 60, "dim")

        total_issues = s["criticals"] + s["warnings"]
        if s["criticals"] > 0:
            self.log("  ⛔ VEREDICTO: ARCHIVO PELIGROSO — No abrir en reproductores.", "danger")
        elif s["warnings"] > 0:
            self.log("  ⚠️  VEREDICTO: ARCHIVO CON ADVERTENCIAS — Proceder con cautela.", "warn")
        else:
            self.log("  ✅ VEREDICTO: Archivo aparentemente seguro.", "safe")
        self.log("═" * 60, "dim")

    # ── Construir dict de resultados para la GUI ──────────────
    def _build_results(self) -> dict:
        s = self.stats
        return {
            "stats":    s,
            "issues":   self.issues,
            "filepath": self.filepath,
            "verdict":  ("danger" if s["criticals"] > 0
                         else "warn" if s["warnings"] > 0
                         else "safe"),
        }


# ─────────────────────────────────────────────────────────────
# INTERFAZ GRÁFICA  (CustomTkinter)
# ─────────────────────────────────────────────────────────────

class SafeGuardApp(ctk.CTk):
    """
    Ventana principal de M3U SafeGuard & Validator.
    Diseño: terminal/hacker oscuro con acentos cyan y verde neón.
    """

    def __init__(self):
        super().__init__()

        # ── Configuración de tema ─────────────────────────────
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title("M3U SafeGuard & Validator  v1.0")
        self.geometry("1000x780")
        self.minsize(800, 600)
        self.configure(fg_color=COLORS["bg_main"])
        self.resizable(True, True)

        # Estado interno
        self._current_file    = None
        self._results         = None
        self._analysis_thread = None

        self._build_ui()
        self._set_initial_state()

    # ─────────────────────────────────────────────────────────
    # CONSTRUCCIÓN DE LA UI
    # ─────────────────────────────────────────────────────────

    def _build_ui(self):
        # ── HEADER ───────────────────────────────────────────
        self._build_header()

        # ── CUERPO PRINCIPAL ──────────────────────────────────
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(1, weight=1)

        # Barra de controles
        self._build_controls(body)

        # Consola de log
        self._build_console(body)

        # Panel lateral de resumen
        self._build_sidebar(body)

        # Barra de estado / progreso
        self._build_statusbar()

    # ── Header ────────────────────────────────────────────────
    def _build_header(self):
        hdr = ctk.CTkFrame(self, fg_color=COLORS["bg_panel"],
                           corner_radius=0, height=64)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        title = ctk.CTkLabel(
            hdr,
            text="  🛡  M3U SafeGuard & Validator",
            font=ctk.CTkFont(family="Courier New", size=20, weight="bold"),
            text_color=COLORS["accent"],
        )
        title.pack(side="left", padx=20, pady=16)

        subtitle = ctk.CTkLabel(
            hdr,
            text="Análisis Estático de Seguridad para listas IPTV",
            font=ctk.CTkFont(family="Courier New", size=11),
            text_color=COLORS["text_dim"],
        )
        subtitle.pack(side="left", pady=16)

        # Indicador de versión a la derecha
        ver = ctk.CTkLabel(
            hdr, text="v1.0  |  Python",
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color=COLORS["neutral"],
        )
        ver.pack(side="right", padx=20)

    # ── Controles ─────────────────────────────────────────────
    def _build_controls(self, parent):
        ctrl = ctk.CTkFrame(parent, fg_color=COLORS["bg_panel"],
                            corner_radius=8, height=60)
        ctrl.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(12, 8))
        ctrl.grid_propagate(False)
        ctrl.columnconfigure(2, weight=1)

        # Botón seleccionar archivo
        self.btn_open = ctk.CTkButton(
            ctrl,
            text="📂  Seleccionar .m3u / .m3u8",
            font=ctk.CTkFont(family="Courier New", size=13, weight="bold"),
            fg_color=COLORS["accent2"],
            hover_color="#5b21b6",
            text_color="white",
            corner_radius=6,
            width=220, height=38,
            command=self._select_file,
        )
        self.btn_open.grid(row=0, column=0, padx=(12, 6), pady=11)

        # Botón analizar
        self.btn_scan = ctk.CTkButton(
            ctrl,
            text="🔍  Analizar",
            font=ctk.CTkFont(family="Courier New", size=13, weight="bold"),
            fg_color=COLORS["accent"],
            hover_color="#0099bb",
            text_color=COLORS["bg_main"],
            corner_radius=6,
            width=120, height=38,
            command=self._start_analysis,
            state="disabled",
        )
        self.btn_scan.grid(row=0, column=1, padx=6, pady=11)

        # Etiqueta del archivo seleccionado
        self.lbl_file = ctk.CTkLabel(
            ctrl,
            text="Ningún archivo seleccionado",
            font=ctk.CTkFont(family="Courier New", size=11),
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        self.lbl_file.grid(row=0, column=2, padx=12, sticky="w")

        # Botón exportar reporte (derecha)
        self.btn_export = ctk.CTkButton(
            ctrl,
            text="💾  Exportar Reporte",
            font=ctk.CTkFont(family="Courier New", size=12),
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_input"],
            text_color=COLORS["warn"],
            border_color=COLORS["warn"],
            border_width=1,
            corner_radius=6,
            width=160, height=38,
            command=self._export_report,
            state="disabled",
        )
        self.btn_export.grid(row=0, column=3, padx=(6, 12), pady=11)

    # ── Consola de log ────────────────────────────────────────
    def _build_console(self, parent):
        console_frame = ctk.CTkFrame(parent, fg_color=COLORS["bg_panel"],
                                     corner_radius=8)
        console_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 8))
        console_frame.rowconfigure(1, weight=1)
        console_frame.columnconfigure(0, weight=1)

        # Título de sección
        ctk.CTkLabel(
            console_frame,
            text="◉  CONSOLA DE ANÁLISIS",
            font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
            text_color=COLORS["accent"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))

        # Widget de texto (usamos tk.Text para control total de tags)
        self.console = tk.Text(
            console_frame,
            bg=COLORS["log_bg"],
            fg=COLORS["log_text"],
            insertbackground=COLORS["log_text"],
            font=("Courier New", 11),
            wrap="word",
            relief="flat",
            borderwidth=0,
            padx=10, pady=8,
            state="disabled",
        )
        self.console.grid(row=1, column=0, sticky="nsew", padx=6, pady=(0, 6))

        # Scrollbar
        sb = ctk.CTkScrollbar(console_frame, command=self.console.yview)
        sb.grid(row=1, column=1, sticky="ns", pady=(0, 6))
        self.console.configure(yscrollcommand=sb.set)

        # Tags de color para la consola
        self.console.tag_configure("safe",   foreground=COLORS["log_text"])
        self.console.tag_configure("warn",   foreground=COLORS["log_warn"])
        self.console.tag_configure("danger", foreground=COLORS["log_danger"])
        self.console.tag_configure("info",   foreground=COLORS["log_info"])
        self.console.tag_configure("dim",    foreground=COLORS["log_dim"])
        self.console.tag_configure("normal", foreground=COLORS["text"])

    # ── Sidebar de resumen ────────────────────────────────────
    def _build_sidebar(self, parent):
        side = ctk.CTkFrame(parent, fg_color=COLORS["bg_panel"],
                            corner_radius=8)
        side.grid(row=1, column=1, sticky="nsew")
        side.columnconfigure(0, weight=1)

        ctk.CTkLabel(
            side,
            text="◉  RESUMEN",
            font=ctk.CTkFont(family="Courier New", size=11, weight="bold"),
            text_color=COLORS["accent"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))

        # ── Indicador de veredicto ────────────────────────────
        verdict_frame = ctk.CTkFrame(side, fg_color=COLORS["bg_card"],
                                     corner_radius=6)
        verdict_frame.grid(row=1, column=0, sticky="ew", padx=10, pady=4)

        self.verdict_icon = ctk.CTkLabel(
            verdict_frame, text="⬜",
            font=ctk.CTkFont(size=36),
            text_color=COLORS["neutral"],
        )
        self.verdict_icon.pack(pady=(12, 2))

        self.verdict_label = ctk.CTkLabel(
            verdict_frame,
            text="SIN ANALIZAR",
            font=ctk.CTkFont(family="Courier New", size=12, weight="bold"),
            text_color=COLORS["neutral"],
        )
        self.verdict_label.pack(pady=(0, 12))

        # ── Tarjetas de métricas ──────────────────────────────
        metrics = [
            ("total_lines",    "📄 Líneas totales",   COLORS["text"]),
            ("channels_found", "📡 Canales",           COLORS["accent"]),
            ("url_lines",      "🔗 URLs analizadas",   COLORS["text"]),
            ("safe_lines",     "✅ Seguras",            COLORS["safe"]),
            ("warnings",       "⚠️  Advertencias",      COLORS["warn"]),
            ("criticals",      "🚨 Amenazas críticas", COLORS["danger"]),
        ]
        self._metric_labels = {}
        for i, (key, label, color) in enumerate(metrics):
            card = ctk.CTkFrame(side, fg_color=COLORS["bg_card"], corner_radius=6)
            card.grid(row=2 + i, column=0, sticky="ew", padx=10, pady=3)
            card.columnconfigure(0, weight=1)

            ctk.CTkLabel(
                card, text=label,
                font=ctk.CTkFont(family="Courier New", size=10),
                text_color=COLORS["text_dim"], anchor="w",
            ).grid(row=0, column=0, sticky="w", padx=10, pady=(6, 0))

            val_lbl = ctk.CTkLabel(
                card, text="—",
                font=ctk.CTkFont(family="Courier New", size=18, weight="bold"),
                text_color=color, anchor="e",
            )
            val_lbl.grid(row=0, column=1, sticky="e", padx=10, pady=(4, 6))
            self._metric_labels[key] = val_lbl

        # Spacer
        side.rowconfigure(2 + len(metrics), weight=1)

        # Botón limpiar consola
        ctk.CTkButton(
            side,
            text="🗑  Limpiar",
            font=ctk.CTkFont(family="Courier New", size=11),
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_input"],
            text_color=COLORS["text_dim"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=6,
            height=32,
            command=self._clear_console,
        ).grid(row=2 + len(metrics) + 1, column=0, sticky="ew", padx=10, pady=(0, 10))

    # ── Barra de estado / progreso ────────────────────────────
    def _build_statusbar(self):
        status = ctk.CTkFrame(self, fg_color=COLORS["bg_panel"],
                              corner_radius=0, height=36)
        status.pack(fill="x", side="bottom")
        status.pack_propagate(False)
        status.columnconfigure(1, weight=1)

        self.status_label = ctk.CTkLabel(
            status,
            text="  Listo. Selecciona un archivo para comenzar.",
            font=ctk.CTkFont(family="Courier New", size=10),
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        self.status_label.pack(side="left", padx=12)

        self.progress_bar = ctk.CTkProgressBar(
            status, width=200, height=10,
            fg_color=COLORS["bg_card"],
            progress_color=COLORS["accent"],
            corner_radius=4,
        )
        self.progress_bar.pack(side="right", padx=12, pady=8)
        self.progress_bar.set(0)

    # ─────────────────────────────────────────────────────────
    # ESTADO INICIAL
    # ─────────────────────────────────────────────────────────

    def _set_initial_state(self):
        self._log_to_console(
            "  M3U SafeGuard & Validator  — Motor de análisis estático\n"
            "  ─────────────────────────────────────────────────────────\n"
            "  Detección de:\n"
            "    ▸ Buffer Overflow (líneas > 1024 chars)\n"
            "    ▸ Protocolos peligrosos / rutas locales\n"
            "    ▸ Inyección de comandos en #EXTINF\n"
            "    ▸ URLs con IPs privadas o credenciales\n"
            "    ▸ Estructura malformada del archivo M3U\n"
            "  ─────────────────────────────────────────────────────────\n"
            "  Selecciona un archivo .m3u o .m3u8 para comenzar.",
            "info"
        )

    # ─────────────────────────────────────────────────────────
    # ACCIONES
    # ─────────────────────────────────────────────────────────

    def _select_file(self):
        path = filedialog.askopenfilename(
            title="Seleccionar lista IPTV",
            filetypes=[
                ("Listas M3U/M3U8", "*.m3u *.m3u8"),
                ("Todos los archivos", "*.*"),
            ]
        )
        if path:
            self._current_file = path
            self._results      = None
            name = os.path.basename(path)
            self.lbl_file.configure(text=f"  {name}", text_color=COLORS["text"])
            self.btn_scan.configure(state="normal")
            self.btn_export.configure(state="disabled")
            self._set_status(f"Archivo cargado: {name}")
            self._reset_metrics()
            self._set_verdict("neutral")
            self._clear_console()
            self._log_to_console(f"  Archivo seleccionado: {path}", "info")

    def _start_analysis(self):
        if not self._current_file:
            return
        if self._analysis_thread and self._analysis_thread.is_alive():
            messagebox.showwarning("En progreso", "Ya hay un análisis en curso.")
            return

        # Deshabilitar controles durante el análisis
        self.btn_scan.configure(state="disabled", text="⏳  Analizando…")
        self.btn_open.configure(state="disabled")
        self.btn_export.configure(state="disabled")
        self._clear_console()
        self._reset_metrics()
        self._set_verdict("neutral")
        self.progress_bar.set(0)
        self._set_status("Analizando…")

        analyzer = M3UAnalyzer(
            filepath=self._current_file,
            log_callback=self._thread_safe_log,
            progress_callback=self._thread_safe_progress,
            done_callback=self._on_analysis_done,
        )
        self._analysis_thread = threading.Thread(target=analyzer.run, daemon=True)
        self._analysis_thread.start()

    def _on_analysis_done(self, results: dict | None):
        """Callback invocado desde el hilo del analizador al terminar."""
        self.after(0, self._apply_results, results)

    def _apply_results(self, results: dict | None):
        """Actualiza la UI con los resultados (ejecutado en el hilo principal)."""
        self.btn_scan.configure(state="normal", text="🔍  Analizar")
        self.btn_open.configure(state="normal")

        if results is None:
            self._set_verdict("danger")
            self._set_status("Error durante el análisis.")
            return

        self._results = results
        s = results["stats"]

        # Métricas
        for key, lbl in self._metric_labels.items():
            lbl.configure(text=str(s.get(key, "—")))

        # Veredicto
        self._set_verdict(results["verdict"])

        # Activar exportar si hay hallazgos
        if results["issues"]:
            self.btn_export.configure(state="normal")

        verdict_text = {
            "safe":   "✅ SEGURO",
            "warn":   "⚠️  ADVERTENCIAS",
            "danger": "⛔ PELIGROSO",
        }.get(results["verdict"], "")
        self._set_status(f"Análisis completo — {verdict_text}")
        self.progress_bar.set(1)

    def _export_report(self):
        if not self._results:
            return
        default_name = (
            "reporte_"
            + Path(self._results["filepath"]).stem
            + "_"
            + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            + ".txt"
        )
        path = filedialog.asksaveasfilename(
            title="Guardar reporte de seguridad",
            defaultextension=".txt",
            initialfile=default_name,
            filetypes=[("Texto plano", "*.txt"), ("Todos", "*.*")],
        )
        if not path:
            return

        try:
            self._write_report(path)
            messagebox.showinfo("Exportado",
                                f"Reporte guardado exitosamente en:\n{path}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo guardar el reporte:\n{e}")

    def _write_report(self, path: str):
        r = self._results
        s = r["stats"]
        lines = []
        sep = "=" * 64

        lines.append(sep)
        lines.append("  M3U SafeGuard & Validator — Reporte de Seguridad")
        lines.append(sep)
        lines.append(f"  Archivo analizado : {r['filepath']}")
        lines.append(f"  Fecha/Hora        : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        lines.append("  ESTADÍSTICAS")
        lines.append("-" * 64)
        lines.append(f"  Líneas totales    : {s['total_lines']}")
        lines.append(f"  Canales detectados: {s['channels_found']}")
        lines.append(f"  URLs analizadas   : {s['url_lines']}")
        lines.append(f"  URLs seguras      : {s['safe_lines']}")
        lines.append(f"  Advertencias      : {s['warnings']}")
        lines.append(f"  Amenazas críticas : {s['criticals']}")
        lines.append("")

        verdict_map = {
            "safe":   "SEGURO — No se detectaron amenazas.",
            "warn":   "ADVERTENCIAS — Revisar antes de usar.",
            "danger": "PELIGROSO — NO abrir en reproductores.",
        }
        lines.append(f"  VEREDICTO: {verdict_map.get(r['verdict'], '')}")
        lines.append(sep)
        lines.append("")

        if r["issues"]:
            lines.append("  HALLAZGOS DETALLADOS")
            lines.append("-" * 64)
            for issue in r["issues"]:
                lines.append(f"  [{issue.severity}] Línea {issue.line_num}")
                lines.append(f"    Categoría : {issue.category}")
                lines.append(f"    Detalle   : {issue.detail}")
                lines.append(f"    Contenido : {issue.line[:100]}")
                lines.append("")
        else:
            lines.append("  No se detectaron problemas de seguridad.")

        lines.append(sep)
        lines.append("  Fin del reporte — M3U SafeGuard & Validator v1.0")
        lines.append(sep)

        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    # ─────────────────────────────────────────────────────────
    # HELPERS DE UI
    # ─────────────────────────────────────────────────────────

    def _thread_safe_log(self, msg: str, tag: str = "normal"):
        """Puente thread-safe para escribir en la consola."""
        self.after(0, self._log_to_console, msg, tag)

    def _thread_safe_progress(self, pct: int):
        """Puente thread-safe para actualizar la barra de progreso."""
        self.after(0, self.progress_bar.set, pct / 100)

    def _log_to_console(self, msg: str, tag: str = "normal"):
        self.console.configure(state="normal")
        self.console.insert("end", msg + "\n", tag)
        self.console.see("end")
        self.console.configure(state="disabled")

    def _clear_console(self):
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")

    def _reset_metrics(self):
        for lbl in self._metric_labels.values():
            lbl.configure(text="—")

    def _set_status(self, msg: str):
        self.status_label.configure(text=f"  {msg}")

    def _set_verdict(self, state: str):
        """Actualiza el indicador visual de veredicto en el sidebar."""
        cfg = {
            "safe":    ("🟢", "SEGURO",        COLORS["safe"]),
            "warn":    ("🟡", "ADVERTENCIAS",  COLORS["warn"]),
            "danger":  ("🔴", "PELIGROSO",     COLORS["danger"]),
            "neutral": ("⬜", "SIN ANALIZAR",  COLORS["neutral"]),
        }.get(state, ("⬜", "—", COLORS["neutral"]))
        self.verdict_icon.configure(text=cfg[0])
        self.verdict_label.configure(text=cfg[1], text_color=cfg[2])


# ─────────────────────────────────────────────────────────────
# PUNTO DE ENTRADA
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        import customtkinter
    except ImportError:
        print("❌ customtkinter no encontrado.")
        print("   Instálalo con:  pip install customtkinter")
        raise SystemExit(1)

    app = SafeGuardApp()
    app.mainloop()
