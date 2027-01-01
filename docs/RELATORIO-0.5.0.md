# AEGIS AV 0.5.0 — Relatório de entrega

Data: 31/12/2026
Projeto: `C:\Users\cinti\AEGIS-AV`
Backup da versão anterior (0.4.0): `C:\Users\cinti\AEGIS-AV-backup-0.4.0`
Versão oficial: **0.5.0** (CMake, `include/aegis/version.hpp`, CLI, GUI, README, CHANGELOG e este relatório)
Pacote de entrega: `C:\Users\cinti\AEGIS-AV-0.5.0.zip` (código-fonte, documentação, testes, `config/`, `rules/` e binários Release em `bin\Release` com `config`/`rules`; sem `build/` nem `quarantine/`)

> Escopo: evolução em **User Mode** apenas. Tudo o que está listado como implementado foi compilado, testado e verificado em execução real nesta máquina. O que depende de driver assinado, privilégio de administrador, serviço ou infraestrutura externa **não** foi incluído e está declarado na seção 2. Nada foi simulado ou falsificado.

---

## 1. Funcionalidades implementadas

### 1.1 Cofre de quarentena criptografado (vault v2)

Arquivos (`src/quarantine_win.cpp`, `include/aegis/quarantine.hpp`):

- **Formato novo** (`magic` `AEGISQ2\n`):
  `magic (8) | IV (16, aleatório por arquivo) | AES-256-CBC com PKCS#7 (corpo cifrado) | HMAC-SHA256 (32, encrypt-then-MAC)`.
  Itens schema 1 antigos (`.qtn` em texto claro) continuam sendo aceitos na restauração.
- **Criptografia**: AES-256-CBC em streaming por blocos de 64 KB com `BCryptEncrypt`/`BCryptDecrypt`; IV novo por item via `BCryptGenRandom`; padding PKCS#7 validado na restauração.
- **Autenticação**: HMAC-SHA256 calculado sobre `magic + IV + ciphertext`, verificado em tempo constante antes de qualquer decifração; tag adulterada, ciphertext alterado ou magic inválido → restauração recusada, arquivo de destino não é criado e o item do cofre é preservado.
- **Chave mestra**: 32 bytes aleatórios guardados em `<cofre>\.aegis_vault_key`, protegidos por **DPAPI** (`CryptProtectData`, escopo `CurrentUser`, entropia `AEGIS-AV-vault-key-v1`). Chaves de cifra e de MAC são derivadas por HMAC-SHA256 com rótulos de domínio (`aegis-vault-key-enc-v1`, `aegis-vault-key-mac-v1`). O arquivo de chave é gravado com `MOVEFILE_WRITE_THROUGH`, criado antes de abrir a origem e mantido permanentemente; uma quarentena falha não apaga a chave.
- **Transação**: fluxo de 0.4.0 mantido (origem aberta com `GENERIC_READ | DELETE`, `FILE_SHARE_READ`, `FILE_FLAG_OPEN_REPARSE_POINT`; cópia em `.tmp`; verificação da cópia; sidecar em `.tmp`; renomeação com `MOVEFILE_WRITE_THROUGH`; releitura; só então exclusão da origem pelo handle aberto), agora com cifragem no passo de cópia e verificação em duas passagens (HMAC → decifra → padding → SHA-256 do texto claro e tamanho) antes de tocar nos metadados. Qualquer falha remove os arquivos criados no cofre (a chave é preservada) e deixa a origem intacta.
- **Sidecar schema 2** (`<guid>.qtn.json`): `schema`, `original_path`, `sha256`, `reason`, `size`, `quarantined_at_utc`, `encryption: "aes-256-cbc-hmac-sha256"`, `created_time_utc`, `last_write_time_utc`, `last_access_time_utc`, `attributes` e `metadata_mac` (HMAC-SHA256 do corpo do sidecar com a chave de MAC do cofre). A restauração verifica o `metadata_mac` antes de confiar em qualquer campo, impedindo redirecionar o destino ou alterar timestamps/atributos. Schema ausente = 1; schemas desconhecidos ou nomes de cifra desconhecidos são rejeitados.
- **Restauração**: aceita `.qtn` ou `.qtn.json`; para schema 2 carrega a chave DPAPI, autentica o sidecar, autentica o `.qtn` (HMAC) antes de escrever qualquer texto claro no destino, decifra, confere padding, tamanho e SHA-256 contra o sidecar, recusa destino existente e locais protegidos do Windows, cria com `CREATE_NEW`, faz flush, re-hash do arquivo restaurado e só então remove `.qtn` + sidecar. Depois da remoção, reaplica **creation time, last-write time, last-access time e atributos** gravados na quarentena; falha ao reaplicar metadados vira aviso (`ok = true`, detalhe em `error`), sem desfazer uma restauração já verificada. Schema 1 continua com o comportamento de 0.4.0 (sem cifra e sem restauração de metadados).

### 1.2 Exclusões de caminho

Arquivos novos: `include/aegis/exclusions.hpp`, `src/exclusions.cpp`.

- `load_exclusions(arquivo, regras, erro)`: uma caminho **absoluto** de arquivo ou diretório por linha, UTF-8 (BOM inicial ignorado), linhas em branco e linhas iniciadas por `#` ignoradas, espaços/tab nas pontas removidos. Curingas (`*`, `?`), caminhos relativos, raízes de unidade (`C:\`) e raízes UNC são rejeitados. Em qualquer erro a carga falha, `erro` é preenchido e as regras anteriores do chamador ficam inalteradas. Arquivo de até 1 MiB; UTF-8 inválido é rejeitado.
- `is_path_excluded(caminho, regras)`: comparação normalizada e case-insensitive, casando o caminho exato ou filho (com fronteira: `C:\x\skip` não casa `C:\x\skip2`).
- **Scanner** (`src/scanner.cpp`, `include/aegis/scanner.hpp`, `include/aegis/types.hpp`):
  - `ScanOptions::excluded_paths`, `ScanSummary::excluded`.
  - Arquivo excluído durante varredura de diretório: veredito `excluded`, SHA-256 vazio, `skipped = false`, nunca aberto/lido/hasheado, contado apenas em `excluded`.
  - Diretório excluído durante varredura: subárvore inteira ignorada silenciosamente (os filhos nem são visitados).
  - Alvo da varredura excluído (arquivo ou diretório): um único resultado `excluded`, sem descer na árvore e sem ler conteúdo.
- **Watcher** (`src/watcher_win.cpp`): exclusões entram no snapshot inicial, na reconciliação, na fila de eventos (`enqueue_pending`) e nas opções da varredura inicial. O monitor **não** emite registros `excluded` (ignora silenciosamente).
- **Relatório JSONL** (`src/report.cpp`): novo campo `"excluded": true|false` (24 campos por linha).
- **CLI**: `--exclusions <arquivo>` e `--no-exclusions` (mutuamente exclusivos; valor ausente ou combinação → 64). Padrão: `config\exclusions.txt` ao lado do executável, se existir. Arquivo malformado → erro e saída 2.
- **GUI**: carrega o mesmo arquivo padrão antes de análise/monitoramento; arquivo malformado aborta com mensagem; resumo mostra `Excluídos`.
- `config\exclusions.txt` incluído apenas com comentários (documenta o formato; nenhuma regra ativa por padrão).

### 1.3 Varredura agendada (Task Scheduler)

Arquivos novos: `include/aegis/schedule.hpp`, `src/schedule.cpp`.

- Construtores puros testáveis: `is_valid_daily_time` (`HH:MM`, 00:00–23:59), `is_valid_task_name` (letras, dígitos, espaço, `_`, `-`, `.`, até 120 caracteres), `quote_windows_argument` (regras de `CommandLineToArgvW`), `xml_escape`, `build_scan_action_arguments` (valida tempo, caminhos e monta `scan "<pasta>" --report "<relatório>" [--db "<db>"] [--quarantine --quarantine-dir "<dir>"]`), `build_scheduled_task_xml` (XML do Task Scheduler 1.4, gatilho diário com `StartBoundary` `AAAA-MM-DDTHH:MM:00`, `DaysInterval 1`, `LogonType InteractiveToken`, `RunLevel LeastPrivilege`, `MultipleInstancesPolicy IgnoreNew`, `StartWhenAvailable true`, `ExecutionTimeLimit PT4H`, comando e argumentos escapados).
- **CLI** (`src/main.cpp`):
  - `aegis.exe schedule install --folder <dir> [--time HH:MM] [--report <arquivo>] [--db <arquivo>] [--quarantine-dir <dir>] [--no-quarantine] [--task-name <nome>]`: valida pasta existente e caminhos absolutos, escreve o XML como arquivo temporário UTF-16 com BOM (`%TEMP%\aegis-schedule-<pid>-<tick>.xml`), chama `schtasks.exe /Create /TN <nome> /XML <arquivo> /F` via `CreateProcessW` e apaga o XML temporário em seguida (sucesso ou falha). Padrões: tarefa `AEGIS AV Scheduled Scan`, hora `03:00`, relatório `%LOCALAPPDATA%\AEGIS AV\scheduled-scan.jsonl` (ou ao lado do exe se `LOCALAPPDATA` não existir), quarentena habilitada com `<exe>\quarantine`.
  - `aegis.exe schedule status [--task-name <nome>]`: `schtasks /Query /TN`; sai 0 se existe, 2 se não existe.
  - `aegis.exe schedule remove [--task-name <nome>]`: `schtasks /Delete /TN ... /F`; sai 0 em sucesso, 2 em falha.
  - Ações/argumentos inválidos → 64.
- Tarefa por usuário, sem exigir administrador. A task chama o `aegis.exe` no caminho atual; mover o executável invalida a tarefa.

### 1.4 Interface gráfica (`src/gui_win32.cpp`)

- Novo botão **`Restaurar arquivo...`** (`kRestoreButton=1005`) com rótulo de dica. Abre `GetOpenFileNameW` filtrando `*.qtn` a partir de `<exe>\quarantine`, executa `restore_quarantined_file` em thread de trabalho e informa o resultado pelos mesmos `PostMessage` já existentes (`kLogMessage`/`kStatusMessage`/`kDoneMessage`); o botão entra no ciclo de habilitação/desabilitação de tarefas ocupadas e no fechamento seguro.
- Carrega `config\exclusions.txt` padrão (se presente) para análise e monitoramento.
- Resumo inclui `Excluídos`; layout do painel de saída e `WM_SIZE` ajustados para o novo rótulo.
- Novo vínculo com `comdlg32`.
- Título/versão: `AEGIS AV 0.5.0 — Segurança do Windows`.

### 1.5 Versão, build e documentação

- `CMakeLists.txt` e `include/aegis/version.hpp` em **0.5.0**; `static_assert` existente mantém cabeçalho e CMake amarrados.
- `CMakeLists.txt` inclui `src/exclusions.cpp` e `src/schedule.cpp` no alvo de núcleo; GUI vincula `comdlg32`.
- Flags mantidas em todos os alvos (inclusive testes): `/W4 /permissive- /EHsc /utf-8 /sdl /guard:cf /GS /Zc:__cplusplus`; link `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf`.
- `README.md`, `CHANGELOG.md` e este relatório atualizados.

---

## 2. O que NÃO foi incluído em 0.5.0 (e por quê)

Estes itens continuam **fora de escopo** e não foram implementados nem simulados:

| Item | Motivo honesto |
| --- | --- |
| Minifilter de kernel / bloqueio pré-execução, proteção de processos/memória/rede, callbacks de kernel, ELAM, PPL, ETW-Ti, eBPF, sandbox, rollback | Exigem driver de kernel assinado (atestação/WHQL), WDK com headers `km`, instalação com privilégio e, para testes, assinatura de teste + VM/reinicialização. A máquina está sem administrador, sem WDK `km` e sem `signtool`/certificado; além disso o escopo do projeto é explicitamente User Mode. |
| Serviço privilegiado, proteção contra adulteração e registro no Windows Security Center | Exigem instalação como administrador e assinatura de código; registrar um provedor não assinado/sem proteção real seria enganoso. |
| Reputação em nuvem e atualização automática de assinaturas/regras | Exigem backend/serviço externo, chaves de assinatura e infraestrutura de rede que não existem neste ambiente; qualquer coisa menor seria um mock. |
| YARA embutido (libyara) | Não foi embutido nem empacotado; o YARA continua sendo CLI externo opcional. A verificação desta entrega usou um `yara64.exe` 4.6.0 oficial baixado temporariamente só para teste (e removido depois); ele **não** acompanha o pacote. |
| Preservação de ACLs e fluxos alternados (ADS) | Não implementada; apenas timestamps e atributos básicos são preservados em schema 2. |
| Lista/navegador de itens da quarentena na GUI | A restauração na GUI usa seletor de arquivo (`GetOpenFileNameW`); não foi criada API `list_quarantine_items()`. |
| Curingas/variáveis de ambiente em exclusões; rotação/recuperação da chave do cofre; agendamento pela GUI; modo de varredura rápida | Não implementados nesta versão. |
| Indicadores em `config\threats.sha256` | Continuam apenas comentários; nenhum hash foi inventado. |

---

## 3. Arquivos modificados / criados (em relação ao backup 0.4.0)

Modificados:

- `CMakeLists.txt`
- `include/aegis/version.hpp`
- `include/aegis/types.hpp` (`ScanOptions::excluded_paths`)
- `include/aegis/scanner.hpp` (`ScanSummary::excluded`)
- `include/aegis/quarantine.hpp`
- `src/scanner.cpp`
- `src/watcher_win.cpp`
- `src/report.cpp`
- `src/quarantine_win.cpp`
- `src/main.cpp`
- `src/gui_win32.cpp`
- `tests/core_tests.cpp`
- `tests/watcher_tests.cpp`
- `tests/quarantine_tests.cpp`
- `README.md`
- `CHANGELOG.md`

Criados:

- `include/aegis/exclusions.hpp`, `src/exclusions.cpp`
- `include/aegis/schedule.hpp`, `src/schedule.cpp`
- `config\exclusions.txt` (apenas comentários)
- `docs\RELATORIO-0.5.0.md` (este arquivo)

---

## 4. Verificações executadas e resultados

Ferramentas: Visual Studio 18 Build Tools (MSVC 19.52, Windows SDK 10.0.26100.0), CMake 4.3.1, gerador “Visual Studio 18 2026”, x64; Python 3.14 para validar JSON; `schtasks.exe` do Windows.

### 4.1 Compilação

- `cmake --build build --config Release --clean-first` → **êxito, 0 erros, 0 warnings** (linhas com `error`/`warning`: 0; `/W4`, sem supressões).
- Binários: todos os 5 executáveis são PE32+ x64 (`machine 0x8664`, `magic 0x020B`) com `DllCharacteristics = 0xC160` → ASLR (`DYNAMIC_BASE` + `HIGH_ENTROPY_VA`), DEP (`NX_COMPAT`) e CFG (`GUARD_CF`).
- `aegis.exe version` → `AEGIS AV 0.5.0` (código 0).

### 4.2 Testes automatizados (`ctest --test-dir build -C Release --output-on-failure`)

| Teste | Conteúdo | Resultado |
| --- | --- | --- |
| `aegis_core_tests` | **203 verificações** (211 com `AEGIS_TEST_YARA_BIN` definido) em 14 seções | **Passou** (~0,1 s) |
| `aegis_watcher_tests` | **11 cenários** de monitoramento | **Passou** (~14 s) |
| `aegis_quarantine_tests` | **198 verificações** em **17 cenários** | **Passou** (~0,45 s) |

Cobertura nova:

- **Core** (`tests/core_tests.cpp`): carga de exclusões com BOM/comentários/linhas em branco/espaços nas pontas; correspondência exata, de filho e case-insensitive; não correspondência por prefixo (`pasta ignorada2`, `skip-me.bin.bak`); rejeição de curinga, caminho relativo, raiz de unidade, UTF-8 inválido e arquivo ausente sem alterar as regras anteriores; varredura com arquivo excluído (`excluded`, SHA vazio, não hasheado), diretório excluído sem visita aos filhos, arquivo-alvo excluído e diretório-alvo excluído (um único resultado); JSONL com `"excluded":true/false`; construtores de agendamento (horários válidos/inválidos, nomes de tarefa, aspas/escapes de argumentos, XML escapado, `StartBoundary`, `DaysInterval`, `InteractiveToken`, `LeastPrivilege`, data inválida); seção opcional de YARA real (pulada por padrão; executada com `AEGIS_TEST_YARA_BIN` → 211 verificações, incluindo acerto de regra e amostra limpa).
- **Watcher** (`tests/watcher_tests.cpp`): cenário novo `path exclusions in monitor` — diretório e arquivo excluídos com o mesmo conteúdo malicioso de um arquivo não excluído; nenhum registro para os excluídos na varredura inicial nem em eventos ao vivo; arquivo não excluído com o mesmo conteúdo é detectado como `malicious` via banco SHA-256.
- **Quarentena** (`tests/quarantine_tests.cpp`): 17 cenários — `move and restore` (formato `AEGISQ2\n`, tamanho = 24 + texto cifrado com padding + 32, ciphertext diferente do texto claro/hash diferente, sidecar schema 2 com `encryption`, timestamps e atributos, `metadata_mac`, restauração pelo sidecar com creation/last-write times e atributos `HIDDEN|NOT_CONTENT_INDEXED` reaplicados, conteúdo íntegro, cofre limpo, chave preservada); `encryption unique IV` (dois arquivos idênticos → ciphertexts diferentes; marcador de texto claro ausente; ambos restauram); `empty file roundtrip` (arquivo de 0 bytes: `.qtn` = 24 + 16 + 32, SHA-256 vazio conhecido, restaura vazio); `wrong hash`; `metadata failure`; `vault verification failure`; `recovery after failure`; `locked file`; `invalid directory`; `reparse points`; `restore protections`; `tamper detection` (magic, ciphertext e tag adulterados → restauração recusada, destino não criado, cofre preservado); `missing vault key` (restauração falha, destino ausente, cofre mantido; nova quarentena recria a chave e restaura); `metadata authentication` (alterar `original_path` no sidecar → HMAC inválido, destino forjado não é criado, cofre+sidecar mantidos; com sidecar original a restauração funciona); `legacy schema 1 plain restore` (restaura e remove `.qtn`+sidecar, sem exigir chave; item schema 1 adulterado é rejeitado); `protected system locations`; `unicode paths`. O contador de arquivos do cofre ignora apenas `.aegis_vault_key`, então qualquer `.tmp`/`.qtn`/`.qtn.json` remanescente ainda reprova o teste. Os testes usam diretórios temporários únicos (`AegisQuarantineTest-...`) e limpam ao final.

Estabilidade (no código final):

- `aegis_watcher_tests.exe` repetido **20 vezes** (5 + 15): **20/20 aprovações**.
- `aegis_quarantine_tests.exe` repetido **10 vezes**: **10/10 aprovações**.
- Nenhum diretório temporário `AegisCoreTest-*`, `aegis-tests-*`, `AegisWatcherTest-*` ou `AegisQuarantineTest-*` remanescente em `%TEMP%`.

### 4.3 CLI — verificação ponta a ponta

- **Varredura com exclusões + banco + quarentena**: pasta com `malware.bin` (conteúdo marcador), `clean.txt` e `skipdir\hidden-malware.bin`; banco com o SHA-256 do marcador; exclusão de `skipdir`; `scan ... --db ... --quarantine --quarantine-dir ... --report ... --exclusions ...` → saída **10**, `[malicious]` para `malware.bin`, `Quarantined: ...\<GUID>.qtn`, `skipdir` não percorrido, `Summary: scanned=2, detections=1, ..., excluded=0, ..., quarantined=1`.
- **Cofre**: `.aegis_vault_key` (298 bytes), `.qtn` (104 bytes = 24 + 16 + 32 + 32) e `.qtn.json` (564 bytes) presentes; `.qtn` **não** contém o marcador em texto claro e começa com `AEGISQ2\n`.
- **Relatório JSONL** validado com `json.loads` (Python 3.14): 2 linhas, 24 chaves por objeto, `malware.bin` com `verdict=malicious`/`quarantined=true`, `clean.txt` com `verdict=no_detection`/`excluded=false`, nenhum item de `skipdir`.
- **Sidecar**: `schema=2`, `encryption=aes-256-cbc-hmac-sha256`, `metadata_mac` com 64 hex, timestamps e `attributes` inteiros.
- **Restauração**: `aegis.exe restore <GUID>.qtn` → saída 0, cofre reduzido a `.aegis_vault_key`, conteúdo restaurado idêntico.
- **Alvo excluído**: `scan <skipdir> --exclusions <arquivo>` → saída 0, `[excluded]`, `Summary: scanned=0, ..., excluded=1`, JSONL com `"verdict":"excluded"`, `"excluded":true`, `sha256:""`.
- **Erros de linha de comando**: `--no-exclusions` ignorou o arquivo padrão e voltou a detectar/quarentenar (saída 10); `--exclusions` com arquivo malformado (`C:\pasta\*.exe`) → saída 2; banco ausente → saída 2; comando desconhecido, `scan` sem alvo, `restore` sem argumento, `schedule` com ação inválida e `schedule install --time 25:00` → saída 64.
- **YARA real (opcional, verificação manual)**: `yara64.exe` 4.6.0 oficial (release `yara-4.6.0-2443-win64.zip`) baixado para `%TEMP%`, amostra com o texto EICAR, `scan <amostra> --yara-bin <yara64.exe> --yara-rules rules\yara\aegis_test_eicar.yar --quarantine --quarantine-dir <cofre> --report <relatório>` → saída 10, `[yara_match]`, `YARA rule match: AEGIS_Test_EICAR_String`, `Quarantined: ...qtn`, amostra removida da origem. `restore <qtn>.json` → saída 0, conteúdo restaurado exato. Nova quarentena e adulteração de 1 byte do ciphertext → `restore` saída 2, mensagem de falha de HMAC, destino **não** criado, `.qtn` preservado. O `yara64.exe` baixado foi removido ao final; **não** acompanha o pacote.
- **YARA no teste automatizado**: `aegis_tests.exe` sem variável → 203 verificações (seção `optional real YARA CLI` marcada `[SKIP]`); com `AEGIS_TEST_YARA_BIN=<yara64.exe>` → 211 verificações, com amostra que casa a regra (`yara_match` + nome da regra) e amostra limpa sem falso positivo.

### 4.4 Agendamento — verificação real no Windows

- `schedule install --folder <pasta temp> --time 03:30 --report <temp>\sched-report.jsonl --quarantine-dir <temp>\sched-quarantine --task-name "AEGIS AV Test 05"` → **saída 0**, `Scheduled task installed: ...` (sem exigir administrador).
- `schedule status --task-name "AEGIS AV Test 05"` → **saída 0**, `Scheduled task exists`; `schtasks /Query /TN ... /FO LIST /V` mostrou a tarefa criada com status “Pronto” e próxima execução no dia seguinte às 03:30 (o ano corrente na máquina estava em 01/01/2027 no momento da verificação).
- `schtasks /Run /TN ...` → tarefa executada de fato; relatório apareceu em `<temp>\sched-report.jsonl` com 1 linha JSON válida para `clean.txt` (`verdict=no_detection`, `excluded=false`).
- `schedule remove --task-name "AEGIS AV Test 05"` → **saída 0**, tarefa excluída; `schedule status` depois → **saída 2** (`Scheduled task not found`). Nenhum XML temporário `aegis-schedule-*` residual em `%TEMP%`. A pasta temporária de teste foi removida.

### 4.5 GUI — verificação de fumaça

- `aegis_gui.exe` iniciado: janela com título `AEGIS AV 0.5.0 — Segurança do Windows`.
- Controles filhos enumerados via `EnumChildWindows`: botões `Analisar pasta`, `Monitorar pasta`, `Parar`, `Abrir quarentena`, `Restaurar arquivo...`, checkbox `Quarentena automática (hash exato / YARA)`, rótulo de dica da restauração e caixa de saída com mensagem de status inicial.
- `CloseMainWindow()` → janela fechada, processo encerrado com **código 0**.
- Não há teste automatizado que clique nos botões (os seletores de pasta/arquivo são diálogos nativos modais); o caminho de restauração é testado pelo motor (`restore_quarantined_file`) e por revisão de código, e o fechamento durante tarefa usa o mesmo fluxo já exercitado pelo teste de encerramento do watcher.

---

## 5. Limitações conhecidas (documentadas e assumidas)

1. **User Mode apenas**: o monitor é reativo por notificações; não bloqueia criação nem execução; sem minifilter, callbacks de kernel, PPL, ELAM, ETW-Ti, proteção de processos/memória/rede, sandbox ou rollback. Arquivos criados e apagados mais rápido que debounce (180 ms) + estabilidade (140 ms) podem escapar; a reconciliação de 1 s reduz, mas não elimina. O monitor para quando o processo encerra.
2. **Chave do cofre**: `.aegis_vault_key` é protegido por DPAPI `CurrentUser` — protege o cofre em repouso contra outros usuários e cópias offline, **não** contra malware rodando como o mesmo usuário logado. Apagar/perder a chave torna os itens já criptografados **irrecuperáveis**; uma nova quarentena recria a chave, mas só os itens novos são restaurados. Copiar o cofre para outro usuário/máquina não permite restauração. Não há rotação nem recuperação de chave. O arquivo de chave permanece no cofre mesmo quando vazio.
3. **Metadados**: timestamps e atributos são reaplicados apenas em itens schema 2 (e falhas viram avisos); ACLs e fluxos alternados (ADS) **não** são preservados; itens schema 1 restauram sem timestamps/atributos originais. O cofre existente mantém sua ACL (a DACL protegida só é aplicada ao criar o diretório).
4. **Exclusões**: são configuração sensível à segurança — quem edita o arquivo pode esconder arquivos das varreduras. Não há curingas, variáveis de ambiente nem expansão de caminhos; caminho precisa ser absoluto. Arquivo malformado é erro duro (CLI 2; GUI aborta). Arquivos excluídos aparecem como `excluded` (não foram analisados); diretórios excluídos e o monitor os ignoram silenciosamente. O padrão `config\exclusions.txt` vem sem regras (apenas comentários).
5. **Agendamento**: a tarefa é por usuário e roda **somente enquanto o usuário está logado** (`InteractiveToken`, `LeastPrivilege`); com a máquina desligada ou usuário desconectado, `StartWhenAvailable` executa na próxima oportunidade após logon. Depende de `schtasks.exe`; mover/renomear `aegis.exe`, `config`, `rules` ou a pasta-alvo pode quebrar a tarefa. Não há serviço SYSTEM, nem agendamento pela GUI. `schedule status` de tarefa ausente imprime a mensagem nativa do `schtasks` no console e sai com código 2.
6. **Detecção**: `config\threats.sha256` continua vazio (só comentários) — nenhum hash foi inventado; a única detecção confirmada sem banco é YARA externo. YARA não é embutido nem empacotado; o teste automatizado de YARA real só roda com `AEGIS_TEST_YARA_BIN`. Authenticode usa apenas cache de revogação, sem rede.
7. **GUI**: restauração usa seletor de arquivo (`*.qtn` a partir de `<exe>\quarantine`), sem lista interna de itens; sem teste automatizado de clique; sem agendamento na GUI.
8. **Reparse points** não são seguidos; **reconciliação** percorre metadados a cada 1 s (perceptível em árvores enormes/rede); arquivos **EFS/em uso** podem falhar como `scan_error`.
9. **Verificação YARA real** desta entrega usou binário oficial baixado temporariamente e removido; o pacote não contém YARA. Sem indicadores e sem YARA instalado pelo usuário, o AEGIS AV 0.5.0 não detecta malware real — é um scanner User Mode com banco vazio, não um antivírus completo.

---

## 6. Recursos que continuam planejados (não implementados)

- Minifilter de kernel / bloqueio pré-execução; proteção em tempo real de processos, memória e rede; callbacks de kernel; ELAM/PPL; ETW-Ti; eBPF; sandbox; rollback.
- Serviço privilegiado, proteção contra adulteração, registro no Windows Security Center, atualização automática e reputação em nuvem.
- YARA embutido (libyara) ou gerenciamento de regras pela GUI; alimentação de indicadores com procedência/assinatura verificadas.
- Preservação de ACLs/ADS; rotação/recuperação da chave do cofre; navegador de quarentena na GUI; agendamento e exclusões editáveis na GUI; curingas/variáveis em exclusões; modo de varredura rápida.

---

## 7. Critério final de aprovação

| Critério | Situação |
| --- | --- |
| Compila em Release x64 | Sim (0 erros, 0 warnings, clean build) |
| Todos os testes aplicáveis passam | Sim (3/3 via CTest; 203/211 core, 11 cenários watcher, 198 checks/17 cenários quarentena) |
| Estabilidade | Watcher 20/20; quarentena 10/10; sem diretórios temporários residuais |
| Cofre criptografado e autenticado | Sim (AES-256-CBC + HMAC-SHA256, DPAPI, schema 2, HMAC do sidecar, detecção de adulteração) |
| Restauração íntegra | Sim (schema 2 com timestamps/atributos; schema 1 legado; rollback e avisos) |
| Exclusões funcionam em CLI, GUI, scanner e watcher | Sim (testes automatizados + verificação CLI) |
| Agendamento funciona no Windows real | Sim (install/status/run/remove verificados; relatório gerado; tarefa de teste removida) |
| Relatórios válidos | Sim (JSONL com 24 campos validado por `json.loads`) |
| Binários endurecidos | Sim (PE32+ x64, `DllCharacteristics=0xC160`: ASLR, DEP, CFG) |
| Documentação corresponde ao código | Sim (README, CHANGELOG e este relatório) |
| Limitações e itens não incluídos declarados | Sim (seções 2 e 5) |

Ressalva honesta: a entrega é um antivírus **User Mode** com banco de assinaturas vazio e YARA externo opcional. As capacidades de bloqueio em tempo real, proteção de kernel, nuvem, serviço/Security Center, libyara embutido e preservação de ACL/ADS **não** existem em 0.5.0 e não foram simuladas. A proteção do cofre em repouso usa DPAPI do usuário atual e não resiste a malware rodando na mesma conta.
