# 🛡️ M3U SafeGuard & Validator
 
> Herramienta de análisis estático de seguridad y validación para listas de reproducción IPTV `.m3u` / `.m3u8`
 
---
 
## ¿Qué es M3U SafeGuard?
 
M3U SafeGuard es una herramienta de análisis estático de seguridad diseñada para inspeccionar archivos `.m3u` y `.m3u8` **antes** de que sean cargados en reproductores multimedia. Su enfoque es completamente defensivo: examina línea por línea el contenido del archivo para detectar y reportar patrones asociados a ejecución de comandos arbitrarios, desbordamientos de búfer y exfiltración de datos.
 
La interfaz gráfica está inspirada en terminales de ciberseguridad y utiliza **CustomTkinter** junto con procesamiento **multihilo** para garantizar un análisis fluido sin bloquear la UI.
 
---
 
## ✨ Características Principales
 
### 🔍 Motor de Análisis Estático
 
| Vector de Riesgo | Descripción |
|---|---|
| **Buffer Overflow** | Detecta líneas que superen los 1024 bytes, previniendo exploits en parsers vulnerables |
| **Inyección de Comandos** | Identifica sustitución de comandos Bash/PowerShell (`$()`, `` ` ``), payloads XSS y caracteres de control en directivas `#EXTINF` |
| **Restricción de Protocolos** | Bloquea esquemas peligrosos: `file://`, `ftp://`, `smb://`, `data:`, `javascript:` |
| **Auditoría de URLs** | Detecta IPs de loopback/privadas (SSRF), puertos inusuales y credenciales expuestas en texto plano |
 
### 🎨 Interfaz Gráfica
 
Paleta oscura de alto contraste con codificación visual por nivel de severidad:
 
- 🟢 **SEGURO** — Sin anomalías estructurales ni de seguridad.
- 🟡 **ADVERTENCIA** — Prácticas inusuales detectadas (puertos raros, IPs locales). Proceder con cautela.
- 🔴 **CRÍTICO / PELIGROSO** — Patrones inequívocos de ataque o payloads activos. **No abrir en reproductores.**
### 📊 Otras capacidades
 
- Consola de logs en tiempo real con código de colores
- Barra de progreso durante el análisis
- Panel lateral con métricas detalladas y veredicto automatizado
- Exportación de reportes técnicos en formato `.txt` agrupados por criticidad
---
 
## 🚀 Instalación
 
### Requisitos previos
 
- Python **3.8 o superior**
### 1. Clonar el repositorio
 
```bash
git clone https://github.com/TU_USUARIO/m3u-safeguard.git
cd m3u-safeguard
```
 
### 2. Instalar dependencias
 
```bash
pip install customtkinter
```
 
---
 
## 💻 Uso
 
```bash
python m3u_safeguard.py
```
 
### Flujo de trabajo
 
```
1. 📂  Seleccionar .m3u / .m3u8   →   Cargar la lista a analizar
2. 🔍  Analizar                   →   Iniciar el motor de escaneo
3. 📋  Consola en tiempo real     →   Observar los hallazgos línea por línea
4. 💾  Exportar Reporte           →   Guardar bitácora técnica (si hay hallazgos)
```
 
---
 
## 🏗️ Arquitectura del Código
 
```
m3u-safeguard/
│
├── m3u_safeguard.py        # Punto de entrada principal
│
├── SecurityIssue           # Modela individualmente cada hallazgo
│   ├── Severidad
│   ├── Categoría
│   ├── Detalle
│   └── Línea de origen
│
├── M3UAnalyzer             # Núcleo de seguridad
│   ├── Algoritmos de regex (re)
│   ├── Validación de RFC de URLs
│   └── Procesamiento asíncrono con hilos
│
└── SafeGuardApp            # Interfaz gráfica (CustomTkinter)
    ├── UI orientada a objetos
    └── Thread-safe via .after()
```
 
**`SecurityIssue`** — Clase que modela cada hallazgo de seguridad con su severidad, categoría, detalle y número de línea.
 
**`M3UAnalyzer`** — Núcleo del proyecto. Implementa expresiones regulares y validación de RFC de URLs para procesar el archivo de forma asíncrona mediante hilos de ejecución.
 
**`SafeGuardApp`** — Interfaz de usuario construida sobre CustomTkinter. Utiliza `.after()` para recibir alertas del motor de análisis de forma thread-safe, sin bloquear el hilo principal.
 
---
 
## 📝 Licencia
 
Este proyecto está bajo la **Licencia MIT**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.
 
---
 
> Desarrollado como herramienta defensiva para auditorías de listas IPTV.
