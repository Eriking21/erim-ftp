<p align="center">
  <img src="resources/app_icon.png" alt="erim-ftp icon" width="96" />
</p>

<h1 align="center">erim-ftp</h1>

<p align="center">
  Servidor nativo em <strong>C++23</strong> para <strong>FTP</strong>, <strong>FTPS</strong> e <strong>SFTP</strong> com CLI (<code>erim-ftp-cli</code>) e interface gráfica nativa com tema escuro (<code>erim-ftp-gui</code>).<br/>
  Zero Python · Zero dependências externas de runtime · Cross-platform (<code>.win.</code> / <code>.unix.</code>)
</p>

<p align="center">
  <img src="resources/gui_preview.png" alt="erim-ftp-gui preview" width="820" />
</p>

---

## Recursos

- **3 protocolos nativos em C++23:**
  - **FTP (`--mode=ftp`):** RFC 959 completo (`PASV`, `EPSV`, `PORT`, `LIST`, `NLST`, `MLSD`, `MLST`, `RETR`, `STOR`, `APPE`, `DELE`, `MKD`, `RMD`, `RNFR`/`RNTO`, `REST`, `SIZE`, `MDTM`).
  - **FTPS (`--mode=ftps`):** Explicit TLS (`AUTH TLS`, `PBSZ 0`, `PROT P`) usando **Windows SChannel + CNG RSA-2048** nativo (certificado autoassinado automático) e OpenSSL no Unix.
  - **SFTP (`--mode=sftp`):** Pilha SSHv2 + SFTP v3 100% em C++23 (`curve25519-sha256`, `ssh-ed25519`, `aes256-ctr`, `hmac-sha2-256`) com suporte a **autenticação por senha, modo anônimo e chave pública `ssh-ed25519` (`authorized_keys`)**.
- **Multi-usuário com ACL por conta (`-u` / `--user=`):**
  - Múltiplas contas separadas por vírgula com permissão individual (`r` ou `rw`, padrão `r`).
  - Padrão ao omitir `-u`: **`::r`** (anônimo somente leitura).
  - Isolamento estrito (*chroot*) na pasta compartilhada (`-d` / `--dir=`).
- **Interface Gráfica (`erim-ftp-gui`) sincronizada com a CLI:**
  - **QR Code nativo** (gerador ISO/IEC 18004 em C++23 puro) para conectar o celular na rede local apontando a câmera.
  - **Logs de atividade em tempo real** (logins, uploads, downloads, exclusões) na GUI e via `erim-ftp-cli --logs`.
  - **Favoritos (presets salvos)** para recarregar pasta, contas, modo e porta em 1 clique.
  - **Bandeja do sistema (*System Tray*)** com menu rápido (`Abrir/Ocultar`, `Parar Todos`, `Sair`).

---

## Download e Instalação (Windows x64)

Baixe o pacote portátil mais recente em **[GitHub Releases](https://github.com/Eriking21/erim-ftp/releases)** (`erim-ftp-v1.3.0-win64.zip`). Os executáveis são compilados com **CRT estático (`/MT`)** e arquitetura genérica **`x86-64`**, sem exigir instalação do Visual C++ Redistributable nem DLLs externas.

- **Uso portátil:** extraia o `.zip` e execute `erim-ftp-gui.exe` ou `erim-ftp-cli.exe` diretamente.
- **Instalação opcional no usuário (`PATH` + Menu Iniciar):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\install.ps1
  ```
  Instala em `%LOCALAPPDATA%\erim-ftp\bin`, adiciona ao `PATH` do usuário e cria o atalho **erim-ftp** no Menu Iniciar.

---

## Uso da CLI (`erim-ftp-cli`)

### Regras de sintaxe
- **Forma curta:** flag + espaço + valor (`-p 2121`)
- **Forma longa:** valor após `=` no mesmo argumento (`--port=2121`)
- **Sem valor:** `-l` / `--list`, `--logs` e `-h` / `--help`

### Parâmetros

| Curta | Longa | Valor | Padrão | Descrição |
| :--- | :--- | :--- | :--- | :--- |
| `-u` | `--user=` | `<regras>` | `::r` | Lista de contas separadas por `,` |
| `-p` | `--port=` | `<port>` | `2121` (FTP/FTPS) / `2222` (SFTP) | Porta TCP de escuta |
| `-d` | `--dir=` | `<caminho>` | `.` | Pasta compartilhada (chroot `/`) |
| `-m` | `--mode=` | `ftp` \| `ftps` \| `sftp` \| `daemon` | `ftp` | Protocolo do servidor (`daemon` lê config JSON via pipe `stdin`) |
| `-s` | `--stop=` | `<port>` \| `all` | — | Encerra o servidor na porta informada (ou todos) |
| `-l` | `--list` | *(sem valor)* | — | Lista os servidores ativos |
| — | `--logs` | *(sem valor)* | — | Exibe logs recentes de conexões e transferências |
| `-h` | `--help` | *(sem valor)* | — | Exibe a ajuda |

### Sintaxe de `--user=` (`<user>[:<password>][:<r|rw>]`)

| Regra | Comportamento |
| :--- | :--- |
| `erim:password:rw` | Usuário `erim`, senha `password`, **leitura e escrita (`rw`)** |
| `jose:pass` | Usuário `jose`, senha `pass`, **somente leitura (`r`)** |
| `gustavo` | Usuário `gustavo`, **sem senha**, **somente leitura (`r`)** |
| `gustavo::rw` | Usuário `gustavo`, **sem senha**, **leitura e escrita (`rw`)** |
| `*:magic_code:r` | **Qualquer usuário** que informar a senha `magic_code` (`r`) |
| `::r` *(ou omitir `-u`)* | **Modo anônimo** (qualquer usuário, sem senha, somente leitura) |
| `::rw` | **Modo anônimo** com leitura e escrita |
| `:pass` / `:pass:r` | ❌ **Inválido** (senha sem usuário — use `*:pass:r`) |

> **Prioridade de autenticação:** correspondência exata de usuário → wildcard com senha (`*:...`) → anônimo (`::r`/`::rw`). Uma conta exata não pode ser burlada usando a senha wildcard ou anônima.

### Autenticação por chave pública SFTP (`ssh-ed25519`)
Adicione suas chaves públicas `ssh-ed25519` em:
- `%LOCALAPPDATA%\erim-ftp\authorized_keys` (Windows) ou `~/.local/share/erim-ftp/authorized_keys` (Unix)
- ou `~/.ssh/authorized_keys`

### Modo Daemon (`--mode=daemon` via pipes anônimos + PBKDF2-HMAC-SHA256)
Os servidores em segundo plano são lançados como `erim-ftp-cli --mode=daemon`:
- **Salt aleatório por usuário a cada lançamento:** antes mesmo de enviar o JSON pelo pipe `stdin`, cada senha recebe um **salt CSPRNG único de 32 bytes** e é derivada com **PBKDF2-HMAC-SHA256 (10.000 iterações)** — nenhuma senha em texto puro trafega pelo pipe nem fica na RAM do daemon.
- **Pipes efêmeros:** o `stdin` é consumido e destruído no kernel ao iniciar, o buffer JSON é zerado com `secure_wipe`, e o daemon devolve `OK` ou `ERR:<motivo>` via pipe `stdout`.
- **Auto-registro e proteção contra reuso de PID:** instâncias iniciadas manualmente via `--mode=daemon` se registram automaticamente em `instances.json`, e a validação de processos ativos verifica o executável do PID (`QueryFullProcessImageNameW` / `/proc/<pid>/exe`) para evitar falsos positivos após reinicialização.

```powershell
# Também pode ser integrado diretamente por scripts/ferramentas externas:
'{"mode":"ftp","port":2121,"dir":"D:\\Downloads","users":"erim:1234:rw,::r"}' | erim-ftp-cli --mode=daemon
```

### Exemplos

```powershell
# Servidor FTP anônimo somente leitura (padrão ::r) na pasta D:\Downloads
erim-ftp-cli -d D:\Downloads

# Múltiplos usuários com permissões distintas na mesma porta
erim-ftp-cli --user=erim:password:rw,::r,gustavo,jose:pass,*:magic_code:r -p 2121 -d D:\Downloads

# FTPS (TLS nativo)
erim-ftp-cli -u erim:1234:rw -m ftps -p 2121 -d D:\Downloads

# SFTP nativo (SSHv2 com suporte a senha e chave pública ssh-ed25519)
erim-ftp-cli -u erim:1234:rw -m sftp -p 2222 -d D:\Downloads

# Listar servidores, ver logs e encerrar
erim-ftp-cli -l
erim-ftp-cli --logs
erim-ftp-cli -s 2121
erim-ftp-cli --stop=all
```

---

## Compilação (CMake Presets + Clang + Ninja)

```powershell
# Build local otimizado para a CPU atual (saída em bin/)
cmake --preset "Release Clang"
cmake --build --preset "Release Clang"

# Build portátil para distribuição (x86-64 genérico + CRT estático /MT, saída em dist/)
cmake --preset "Dist Clang"
cmake --build --preset "Dist Clang"
```

### Estrutura do projeto
```text
erim-ftp/
├── CMakeLists.txt
├── CMakePresets.json
├── CMake/               # módulos customizados (compiler_options, platform, dependencies)
├── dependencies/
│   ├── nlohmann/        # JSON (registro e favoritos)
│   ├── erim_crypto/     # SHA-256/512, HMAC-SHA256, PBKDF2, AES-256-CTR, X25519, Ed25519
│   └── erim_qr/         # gerador nativo de QR Code ISO/IEC 18004 (ECC-M)
├── includes/            # headers comuns + cross-platform (.win.hpp / .unix.hpp)
├── srcs/                # implementações comuns + cross-platform (.win.cpp / .unix.cpp)
├── scripts/             # install.ps1 (instalador opcional no PATH + Menu Iniciar)
└── resources/           # app.ico, app_icon.png, gui_preview.png e erim_ftp.rc
```

---

**Developed by Erim**
