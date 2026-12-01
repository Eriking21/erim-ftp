<p align="center">
  <img src="resources/app_icon.png" alt="erim-ftp icon" width="96" />
</p>

<h1 align="center">erim-ftp</h1>

<p align="center">
  Servidor nativo em <strong>C++23</strong> para <strong>FTP</strong>, <strong>FTPS</strong> e <strong>SFTP</strong> com interface de linha de comando (<code>erim-ftp-cli</code>) e interface gráfica nativa (<code>erim-ftp-gui</code>).<br/>
  Zero Python · Zero dependências externas de runtime · Cross-platform (<code>.win.</code> / <code>.unix.</code>)
</p>

---

## Recursos

- **3 protocolos nativos em C++23:**
  - **FTP (`--mode=ftp`):** RFC 959 completo (`PASV`, `EPSV`, `PORT`, `LIST`, `NLST`, `MLSD`, `MLST`, `RETR`, `STOR`, `APPE`, `DELE`, `MKD`, `RMD`, `RNFR`/`RNTO`, `REST`, `SIZE`, `MDTM`).
  - **FTPS (`--mode=ftps`):** Explicit TLS (`AUTH TLS`, `PBSZ 0`, `PROT P`) usando **Windows SChannel + CNG RSA-2048** nativo (com certificado autoassinado gerado automaticamente) e OpenSSL no Unix.
  - **SFTP (`--mode=sftp`):** Pilha SSHv2 + SFTP v3 100% em C++23 (`curve25519-sha256`, `ssh-ed25519`, `aes256-ctr`, `hmac-sha2-256`) compatível com OpenSSH `sftp`, FileZilla e WinSCP.
- **Multi-usuário com ACL por conta (`-u` / `--user=`):**
  - Múltiplas contas separadas por vírgula com permissão individual (`r` ou `rw`, padrão `r`).
  - Suporte a modo anônimo (`::r` / `::rw`, padrão ao omitir `-u`), usuários sem senha (`gustavo`) e wildcard de usuário com código/senha (`*:magic_code:r`).
  - Isolamento estrito (*chroot*) na pasta compartilhada (`-d` / `--dir=`).
- **Gerenciamento de daemons sincronizado:**
  - `erim-ftp-cli` e `erim-ftp-gui` compartilham o mesmo registro de instâncias ativas — inicie pela GUI e pare pela CLI (ou vice-versa).

---

## Uso da CLI (`erim-ftp-cli`)

### Regras de sintaxe
- **Forma curta:** flag + espaço + valor (`-p 2121`)
- **Forma longa:** valor após `=` no mesmo argumento (`--port=2121`)
- **Sem valor:** `-l` / `--list` e `-h` / `--help`

### Parâmetros

| Curta | Longa | Valor | Padrão | Descrição |
| :--- | :--- | :--- | :--- | :--- |
| `-u` | `--user=` | `<regras>` | `::r` | Lista de contas separadas por `,` |
| `-p` | `--port=` | `<port>` | `2121` (FTP/FTPS) / `2222` (SFTP) | Porta TCP de escuta |
| `-d` | `--dir=` | `<caminho>` | `.` | Pasta compartilhada (chroot `/`) |
| `-m` | `--mode=` | `ftp` \| `ftps` \| `sftp` | `ftp` | Protocolo do servidor |
| `-s` | `--stop=` | `<port>` \| `all` | — | Encerra o servidor na porta informada (ou todos) |
| `-l` | `--list` | *(sem valor)* | — | Lista os servidores ativos |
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

### Exemplos

```powershell
# Servidor FTP anônimo somente leitura (padrão ::r) na pasta D:\Downloads
erim-ftp-cli -d D:\Downloads

# Múltiplos usuários com permissões distintas na mesma porta
erim-ftp-cli --user=erim:password:rw,::r,gustavo,jose:pass,*:magic_code:r -p 2121 -d D:\Downloads

# FTPS (TLS nativo)
erim-ftp-cli -u erim:1234:rw -m ftps -p 2121 -d D:\Downloads

# SFTP nativo (SSHv2)
erim-ftp-cli -u erim:1234:rw -m sftp -p 2222 -d D:\Downloads

# Listar servidores ativos e encerrar
erim-ftp-cli -l
erim-ftp-cli -s 2121
erim-ftp-cli --stop=all
```

---

## Interface Gráfica (`erim-ftp-gui`)

Execute `erim-ftp-gui` para abrir o gerenciador nativo com tema escuro:
- Seletor nativo de pasta, construtor rápido de contas/permissões (`r` / `rw`), escolha de modo (`ftp` / `ftps` / `sftp`) e porta.
- Lista de servidores ativos atualizada automaticamente a cada 2 segundos com ícones por protocolo, cópia rápida de URL (ou duplo clique), abrir pasta e parar selecionado/todos.

---

## Compilação (CMake Presets + Clang + Ninja)

```powershell
# Configurar (Debug ou Release)
cmake --preset "Release Clang"

# Compilar erim-ftp-cli e erim-ftp-gui (saída em bin/)
cmake --build --preset "Release Clang"
```

### Estrutura do projeto
```text
erim-ftp/
├── CMakeLists.txt
├── CMakePresets.json
├── CMake/               # módulos customizados (compiler_options, platform, dependencies)
├── dependencies/        # nlohmann/json e erim_crypto (SHA-256/512, AES-256-CTR, X25519, Ed25519)
├── includes/            # headers comuns + cross-platform (.win.hpp / .unix.hpp)
├── srcs/                # implementações comuns + cross-platform (.win.cpp / .unix.cpp)
└── resources/           # app.ico, app_icon.png e erim_ftp.rc
```

---

**Developed by Erim**
