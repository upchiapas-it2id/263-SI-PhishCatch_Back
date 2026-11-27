<p align="center">
  <img src="logo.png" alt="PhishCatch Logo" width="120" />
</p>

# PhishCatch - Backend API

API RESTful de análisis dinámico de enlaces e inspección forense de correos electrónicos para la detección temprana y mitigación de ataques de **Phishing**, **Ingeniería Social** y **Malware** bajo arquitectura **Zero Trust**.

![Vista previa de PhishCatch](preview.png)

---

## Características Principales

* **Motor Dual de Threat Intelligence:** Orquestación asíncrona paralela (`asyncio.gather`) entre **VirusTotal API v3** y **Google Safe Browsing API v4** con lógica de consenso Zero Trust.
* **Análisis Forense de Correos (`.eml` y Texto Original):**
  * Verificación de cabeceras de autenticación de remitente (**SPF**, **DKIM** y **DMARC**).
  * Desensamblado MIME (`multipart/alternative`, decodificación `quoted-printable`).
  * Extracción de URLs reales mediante parser DOM HTML (`HTMLParser`) para detectar enlaces engañosos.
* **Historial Auditable:** Persistencia relacional de escaneos y evidencias en **PostgreSQL (`JSONB`)**.
* **Auditoría SAST con CodeQL:** Regla personalizada (`codeql-custom-queries-python/example.ql`) para detección de ejecución arbitraria y deserialización insegura (`CWE-94`, `CWE-502`).

---

## Controles de Seguridad Implementados (5 / 5)

| # | Control de Seguridad | Implementación en PhishCatch |
| :-: | :--- | :--- |
| 1 | **Validación de entradas** | Esquemas estrictos con **Pydantic v2** (`app/schemas/`) para URLs, texto de correo y credenciales. |
| 2 | **Autenticación / Sesiones seguras** | Flujo **OAuth2** con tokens **JWT (`HS256`)** firmados y validación por dependencia (`get_current_user`). |
| 3 | **Hashing fuerte de contraseñas** | Hashing unidireccional con **bcrypt** y *salting* automático (`app/core/security.py`). |
| 4 | **Rate Limiting** | Middleware de ventana deslizante por IP (`RateLimitMiddleware` en `app/core/middleware.py`): 10 req/min en rutas de autenticación y 60 req/min en API general (`429 Too Many Requests`). |
| 5 | **Cabeceras HTTP de seguridad** | Middleware `SecurityHeadersMiddleware` que inyecta `Content-Security-Policy` (CSP), `Strict-Transport-Security` (HSTS), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` y `Permissions-Policy`. |

---

## Stack Tecnológico

* **Backend:** Python 3.10+, FastAPI, Uvicorn, Pydantic v2, HTTPX
* **Base de Datos:** PostgreSQL, SQLAlchemy 2.0, Alembic
* **Seguridad:** PyJWT / python-jose, Passlib + Bcrypt, CodeQL
* **Infraestructura:** Docker, Docker Compose, Railway

---

## Endpoints Principales

| Método | Ruta | Descripción | Auth |
| :--- | :--- | :--- | :---: |
| `POST` | `/api/v1/auth/register` | Registro de usuario | No |
| `POST` | `/api/v1/auth/login` | Inicio de sesión (retorna JWT) | No |
| `GET` | `/api/v1/auth/me` | Perfil del usuario autenticado | Sí |
| `POST` | `/api/v1/scan/url` | Escaneo dual de URL (VirusTotal + Google Safe Browsing) | Sí |
| `POST` | `/api/v1/scan/email` | Análisis forense de archivo `.eml` | Sí |
| `POST` | `/api/v1/scan/email/text` | Análisis forense desde texto original (`text/plain` o JSON) | Sí |
| `GET` | `/api/v1/history/` | Historial de escaneos del usuario | Sí |
| `GET` | `/health` | Estado del servicio | No |

---

## Instalación y Ejecución Local

### 1. Clonar el repositorio e instalar dependencias
```bash
git clone <url-del-repositorio>
cd "Seguridad informatica"
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configurar variables de entorno
Copia `.env.example` a `.env` y completa tus credenciales:
```env
DATABASE_URL=postgresql://usuario:password@localhost:5432/phishcatch
SECRET_KEY=tu_clave_secreta_jwt
VIRUSTOTAL_API_KEY=tu_api_key_virustotal
GOOGLE_SAFE_BROWSING_API_KEY=tu_api_key_google
```

### 3. Ejecutar con Uvicorn o Docker
```bash
# Ejecución directa
uvicorn app.main:app --reload

# O con Docker Compose
docker-compose up --build
```

Documentación interactiva disponible en `/docs` (Swagger UI) y `/redoc`.

---

## Licencia

Este proyecto se distribuye bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
