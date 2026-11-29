# MCP Security & Audit Gateway

Proxy de seguridad local para servidores MCP. Se coloca entre el cliente MCP y
el servidor, intercepta JSON-RPC 2.0 por `stdio`, decide si cada `tools/call`
pasa o se bloquea, y registra todas las decisiones en una auditoría con cadena
SHA-256.

No es un servidor central: corre en la misma máquina que el cliente MCP.

## Qué protege

- Allowlist / blocklist de herramientas.
- Argument keys prohibidos y búsqueda recursiva en JSON anidado.
- Reglas regex con severidad, targets y ámbito por herramienta.
- Modo `monitor` para medir falsos positivos sin bloquear.
- Detección de secretos: OpenAI, Anthropic, AWS, GitHub, GitLab, Slack,
  Google, Stripe, Hugging Face, npm, JWT, private keys, bearer, entropía.
- SSRF: HTTPS obligatorio, dominios permitidos, puertos bloqueados,
  credenciales en URL, canonicalización de IPs decimal/hex/octal/IPv4-mapped
  y validación sobre la IP resuelta.
- Path policy: normalización URL/Base64/hex/NFKC, `..`, `%2e%2e%2f`,
  `..%5c`, `/etc/passwd`, `/etc/hosts`, `.ssh`, `.aws`, `.kube`, `.docker`,
  `.git-credentials`, `.env`, `System32`, traversal Unicode.
- Allowlist de raíces (`[paths] allowed_roots`).
- Límites de tamaño y rate limiting por herramienta/sesión.
- Aprobación humana de un solo uso: SHA-256 canónico de `tool + arguments`,
  caducidad y consumo atómico (`.consumed`).
- DLP de respuestas: redacta o bloquea secretos; `redact_keys` redacta el
  valor de claves JSON sensibles.
- Auditoría tamper-evident: `seq`, `prev_hash`, `hash`, rotación y
  `audit verify` sobre los archivos retenidos.
- Hot reload de reglas/allowlist/blocklist/aprobación.
- Hash de política externo por `--policy-sha256` o
  `MCP_GATEWAY_POLICY_SHA256`.
- Batch rechazado por defecto (`allow_batch = false`).
- Logs JSON para SIEM.
- Notificaciones externas no bloqueantes a Discord/Slack/Telegram (worker con
  canal acotado; si falla o tarda, el proxy sigue).
- Modos de enforcement: `strict`, `junior_test` y `monitor_all`, con gracia de
  fallos leves y bloqueo duro para severidades críticas.

## Requisitos

- Windows 10/11 x86_64.
- Rust 1.85 o superior: <https://rustup.rs>
- Compilador MinGW-w64. La forma más simple es
  [w64devkit](https://github.com/skeeto/w64devkit/releases) (no requiere
  instalación, se descomprime y listo).
- Python 3.9+ solo para el servidor de pruebas.

Instalar el target GNU de Rust:

```powershell
rustup default stable-x86_64-pc-windows-gnu
```

## Instalación

```powershell
git clone https://github.com/cardozorodastiagoluis-spec/mcp-security-gateway.git
cd mcp-security-gateway
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

`build.ps1` busca w64devkit en el PATH y en `C:\Rust\tools\w64devkit\w64devkit`,
`C:\w64devkit` y `%LOCALAPPDATA%\w64devkit`. Si no lo encuentra, usa el
toolchain GNU de rustup.

El binario queda en:

```text
target\release\mcp-gateway.exe
```

Para instalarlo en un PATH propio:

```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\mcp-gateway" | Out-Null
Copy-Item .\target\release\mcp-gateway.exe "$env:LOCALAPPDATA\mcp-gateway\" -Force
```

## Uso

```powershell
# Ejecutar
.\target\release\mcp-gateway.exe run --policies policies.toml --audit audit.jsonl -- python examples\mock_mcp.py

# Validar (con hash opcional)
.\target\release\mcp-gateway.exe validate --policies policies.toml --policy-sha256 <hash>

# Verificar auditoría
.\target\release\mcp-gateway.exe audit verify --audit audit.jsonl

# Aprobar
.\target\release\mcp-gateway.exe approve --dir approvals <id>

# Crear política
.\target\release\mcp-gateway.exe policy init --profile strict --output policies.toml
```

Ejemplo con un cliente MCP real:

```powershell
.\target\release\mcp-gateway.exe run `
  --policies .\policies.toml `
  --audit .\audit.jsonl `
  -- npx -y @modelcontextprotocol/server-filesystem C:\srv\files
```

## Configuración

```toml
[gateway]
allow_batch = false
log_format = "json"
# enforcement_mode = "strict"  # strict | junior_test | monitor_all
# grace_failures_per_session = 5
# hard_block_severities = ["critical"]

[notify]
enabled = false
provider = "discord"          # discord | slack | telegram
webhook_url_env = "MCP_GATEWAY_NOTIFY_URL"
min_severity = "medium"
notify_on_approval = true
timeout_ms = 1500

[ssrf]
enabled = true
require_https = true
allowed_domains = ["api.openai.com"]
blocked_ports = [22, 23, 25, 445, 1433, 3306, 5432, 6379, 27017]
allow_private = false

[paths]
allowed_roots = ["C:/srv/files"]
block_sensitive = true

[dlp]
mode = "redact"          # redact | block
redact_keys = true
min_entropy = 4.5
```

La URL del webhook nunca se escribe en `policies.toml`: se lee de la variable
de entorno indicada en `webhook_url_env`. Para Telegram se añade además
`MCP_GATEWAY_NOTIFY_CHAT_ID`.

Hash de política (desde fuera del directorio del agente):

```powershell
$env:MCP_GATEWAY_POLICY_SHA256 = (Get-FileHash .\policies.toml -Algorithm SHA256).Hash.ToLower()
.\target\release\mcp-gateway.exe run --policies .\policies.toml --audit .\audit.jsonl -- python examples\mock_mcp.py
```

## Pruebas

```powershell
powershell -ExecutionPolicy Bypass -File .\test.ps1
powershell -ExecutionPolicy Bypass -File .\test-unit.ps1
```

- Integración: 26 PASS (ALLOW, blocklist, SQLi, rutas, DLP, SSRF, traversal
  codificado, SQL con comentarios, Unicode, anidados, monitor, aprobación de
  un solo uso, batch, hash, cadena, manipulación y junior_test).
- Unitarios: 11 PASS (IPs alternativas, concurrencia de aprobación, fingerprint
  canónico, hash de política, rotación de auditoría, enforcement y notifier).

`policies-junior.toml` es un perfil de prueba aparte; `policies.toml` sigue
siendo strict y no cambia su comportamiento.

## Estructura

```text
.
├─ Cargo.toml
├─ Cargo.lock
├─ build.ps1
├─ test.ps1
├─ test-unit.ps1
├─ policies.toml
├─ policies-junior.toml
├─ examples/mock_mcp.py
└─ src/
   ├─ main.rs
   ├─ cli.rs
   ├─ config.rs
   ├─ jsonrpc.rs
   ├─ audit.rs
   ├─ approval.rs
   ├─ ratelimit.rs
   ├─ dlp.rs
   ├─ ssrf.rs
   ├─ notify.rs
   ├─ enforcement.rs
   ├─ policy/
   │  ├─ engine.rs
   │  ├─ paths.rs
   │  ├─ secrets.rs
   │  └─ store.rs
   ├─ transport/{mod.rs,stdio.rs}
   └─ proxy.rs
```

## Límites y riesgos residuales

- Redirecciones HTTP: el gateway valida la URL inicial; si el servidor MCP
  sigue un 302 hacia una IP interna, el gateway no lo ve. Solución: desactivar
  redirecciones en el servidor o usar egress proxy.
- DNS rebinding: mitigado en el gateway (valida la IP resuelta), residual en
  el servidor MCP (vuelve a resolver). Solución: egress proxy o conectar a la
  IP validada.
- Symlinks / TOCTOU: la normalización es léxica; usar volumen de solo
  lectura, `allowed_roots` y `O_NOFOLLOW` en el servidor.
- Permisos: `approvals/`, `policies.toml` y `audit.jsonl` deben tener ACL de
  solo lectura para el usuario del agente.
- Regex: es segunda capa; la defensa principal es allowlist + rol de BD de
  solo lectura + egress proxy.
- Batch: rechazado por defecto; si `allow_batch = true`, las respuestas batch
  no pasan por DLP.
- Solo stdio; SSE/HTTP aún no está implementado.

## Licencia

MIT. Ver [LICENSE](LICENSE).