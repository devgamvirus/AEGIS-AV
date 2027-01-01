# AEGIS AV 0.4.0 — Relatório de entrega

Data: 31/12/2026
Projeto: `C:\Users\cinti\AEGIS-AV`
Backup pré-alterações: `C:\Users\cinti\AEGIS-AV-backup-0.3.3-debug`
Versão oficial: **0.4.0** (CMake, `include/aegis/version.hpp`, CLI, GUI, README, CHANGELOG e este relatório)
Pacote de entrega: `C:\Users\cinti\AEGIS-AV-0.4.0.zip` (código-fonte, documentação, testes e binários Release em `bin\Release` com `config`/`rules`; sem `build/`)

> Escopo: correções e melhorias em **User Mode** apenas. Nenhum driver, minifilter, callback de kernel, ELAM, PPL, ETW-Ti, eBPF, sandbox ou rollback foi criado. O monitoramento continua sendo um scanner reativo por notificações: **não bloqueia a execução de malware**.

---

## 1. Problemas encontrados na auditoria

| # | Área | Problema | Gravidade |
| --- | --- | --- | --- |
| 1 | Compilação | `src/scanner.cpp` não compilava: `scan_one_file_guarded` chamava `scan_one_file` antes da declaração. | Bloqueante |
| 2 | Watcher | `ReadDirectoryChangesW` pode retornar `TRUE` com a leitura overlapped ainda pendente. O código chamava `SetEvent` manualmente; o pump acordava antes da conclusão, `GetOverlappedResult(..., FALSE)` falhava com `ERROR_IO_INCOMPLETE (996)` e o monitor **encerrava sem analisar arquivos novos** (falha intermitente, ~7 de 15 execuções no teste original). | Crítica |
| 3 | Watcher | Sem debounce, sem fila de pendências, sem deduplicação, sem retry para arquivos bloqueados/em escrita, sem tratamento de overflow (`ERROR_NOTIFY_ENUM_DIR`), sem cancelamento ordenado; hashing rodava na thread de eventos. | Alta |
| 4 | Watcher | Impressões de depuração `[watcher-debug]` / `[test-debug]` em `stderr`. | Baixa |
| 5 | Quarentena | Fluxo não transacional: movia o arquivo para o cofre, calculava o hash depois e não validava de volta; falha de metadados deixava o arquivo já removido da origem, sem sidecar recuperável. Sem proteção contra reparse points, sem validação de hash esperado, sem ACL restritiva, sem rollback. | Crítica |
| 6 | Quarentena | `restore_quarantined_file` declarado no header, mas não implementado. | Alta |
| 7 | Scanner | Heurística `suspicious` contava como detecção (`detections`); `skipped` contava como analisado; falha de YARA configurado virava `no_detection` (falso "limpo"); sem proteção de exceções por arquivo/alvo; callback com exceção abortava a varredura. | Alta |
| 8 | Scanner/PE | `max_file_size` e cancelamento limitados; nenhuma checagem de mudança do arquivo durante o hash (TOCTOU parcial). *(O parser PE já era limitado, mas sem testes para PE32, truncamentos, offsets inválidos, overflow e entropia baixa.)* | Média |
| 9 | YARA | `CreateProcess` com `hStdInput` do processo pai (inválido em app GUI sem console) podia falhar. | Média |
| 10 | GUI | Versão fixa "0.3.1"; nenhuma captura de exceção nas threads de trabalho; criação de thread sem tratamento; `PostMessage` com `new std::wstring` vazava se a janela fosse destruída com mensagens pendentes; resumo não separava detecções confirmadas, suspeitas, ignoradas, erros e quarentena. | Alta |
| 11 | CLI | Versão fixa "0.3.1"; sem comando de restauração; validação frouxa de argumentos (`--yara-bin`/`--yara-rules` isolados, `--max-mb`); relatório JSONL sem os novos campos; sem tratamento de exceção no topo. | Média |
| 12 | Relatórios | O escape JSON copiava bytes crus; detalhes em página de código ANSI ou caminhos inválidos podiam gerar JSONL inválido. | Média |
| 13 | Versão | `CMakeLists.txt` em 0.3.3, `version.hpp` em 0.4.0 sem uso, README com texto literal `\n` e instruções obsoletas (ex.: botão "Parar monitoramento" inexistente). | Média |
| 14 | Testes | Cobertura mínima: um teste de watcher frágil e um conjunto core pequeno; sem testes de quarentena/restauração. | Alta |

## 2. Correções implementadas

### 2.1 Watcher (`src/watcher_win.cpp`, `include/aegis/watcher.hpp`)
- **Causa raiz corrigida**: a conclusão vem exclusivamente do evento sinalizado pelo sistema + `GetOverlappedResult`; o evento nunca é setado manualmente; `ResetEvent` + `OVERLAPPED{}` são refeitos a cada novo armamento em buffer alternado (2 × 64 KB).
- Modelo de threads: thread chamadora (varredura inicial + pump de notificações), thread `worker` (varredura debounced), thread `reconciler` (reconciliação periódica) e thread `bridge` (converte `stop_requested`/`ScanOptions::cancel` no evento interno de parada).
- Fila de pendências com chave normalizada (case-insensitive), deduplicação, debounce de 180 ms, gate de estabilidade (duas amostras de tamanho/data de escrita separadas por 140 ms) e contador de geração para reanalisar se o arquivo mudar durante a varredura.
- Retentativas: até 5 tentativas com backoff exponencial (300 ms → 600 ms → 1.2 s → 1.2 s) para erros transitórios (arquivo bloqueado, compartilhamento negado, arquivo alterado durante o hash); se persistir, emite `scan_error` (nunca `no_detection`).
- Reconciliação por metadados a cada 1 s e imediata após overflow; arquivos inalterados não são re-hasheados.
- Overflow (`ERROR_NOTIFY_ENUM_DIR` ou conclusão com 0 bytes) gera `watch_warning` e reconciliação completa; overflow síncrono ao armar é rearmado com fallback.
- Encerramento ordenado: `CancelIoEx` + `GetOverlappedResult` drenam a leitura pendente; `worker`, `reconciler` e `bridge` são juntadas via RAII; nenhum thread destacado.
- Reparse points não são seguidos; subtree do diretório de quarentena é excluído; alvo de monitoramento dentro da quarentena é rejeitado.
- Callback do usuário protegido por `try/catch` (callback que lança não derruba threads).

### 2.2 Quarentena e restauração (`src/quarantine_win.cpp`, `include/aegis/quarantine.hpp`)
- Fluxo transacional: valida hash esperado, origem (arquivo regular, não diretório, não reparse point, fora do cofre, fora de locais protegidos do Windows) e cofre (cria com DACL protegida — SYSTEM/Administradores/Proprietário — se novo; rejeita arquivo ou reparse point) → abre a origem com `GENERIC_READ | DELETE`, `FILE_SHARE_READ` apenas e `FILE_FLAG_OPEN_REPARSE_POINT` → copia em streaming para `<GUID>.qtn.tmp` calculando SHA-256 no mesmo buffer → confere tamanho e hash contra o valor da varredura → relê a cópia do disco e verifica o SHA-256 → grava `<GUID>.qtn.json.tmp`, flush, renomeia com `MOVEFILE_WRITE_THROUGH`, relê e compara byte a byte → só então marca a exclusão da origem pelo handle já aberto (`SetFileInformationByHandle`/`FileDispositionInfo`) e confirma que sumiu → em qualquer falha anterior, remove tudo o que foi criado no cofre e deixa a origem intacta.
- Nomes únicos por `CoCreateGuid` (colisões práticas inexistentes). Recusa quarentena automática em `Windows`, `Program Files`, `Program Files (x86)` e `ProgramData`.
- `restore_quarantined_file`: aceita `.qtn` ou `.qtn.json`, valida sidecar, SHA-256 registrado e caminho original absoluto; recusa destino existente (sem sobrescrita), locais protegidos, extensões inválidas e metadados malformados; verifica a cópia no cofre; cria diretórios-pai ausentes; copia com `CREATE_NEW`, flush, re-hash do arquivo restaurado; só então apaga a cópia do cofre e o sidecar (com rollback se a remoção do cofre falhar).
- Hooks de injeção de falha (`quarantine_file_for_test`) usados apenas pelos testes; o código de produção usa `quarantine_file`.

### 2.3 Scanner, PE, hash, YARA (`src/scanner.cpp`, `src/pe_analyzer.cpp`, `src/hash_win.cpp`, `src/yara_runner_win.cpp`, `src/path_util.hpp`)
- `scan_target` e `scan_one_file` protegidos contra `std::bad_alloc`, `std::exception` e exceções desconhecidas; callback protegido.
- Vereditos separados: `malicious` / `yara_match` (confirmados, contam `detections`), `suspicious` (heurística ≥ 40/100, contam `suspicious`), `analysis_incomplete` (YARA configurado falhou → conta `errors`, nunca "limpo"), `skipped` (tamanho, cancelamento, reparse point), `scan_error` (com `transient_error` para condições provavelmente temporárias).
- Quarentena automática só para hash exato na base ou YARA confirmado; heurística nunca dispara quarentena.
- `hash_win.cpp` já validava tamanho, limite, cancelamento e mudança durante o hash (snapshot antes/depois); mantido e coberto por testes de cancelamento/limite.
- Parser PE revisado e coberto por testes (PE32 e PE32+, tabela de imports de 32 e 64 bits, truncamentos em cada estágio, offsets inválidos, overflow de campos de 32 bits, diretório de imports não terminado, entropia baixa/alta, peso de nomes de packer). Nenhum crash; todas as leituras limitadas ao tamanho do arquivo e à janela de cabeçalho de 2 MB.
- Runner YARA: `stdin` do filho agora é um handle explícito de `NUL` (com `SECURITY_ATTRIBUTES` herdável), evitando falha em processos GUI sem console.
- `src/path_util.hpp`: utilitários compartilhados de reparse point e comparação canônica de caminhos (case-insensitive via `CompareStringOrdinal`).

### 2.4 Relatório JSONL (`include/aegis/report.hpp`, `src/report.cpp`)
- Escrita separada do CLI, uma linha JSON por resultado, UTF-8, LF.
- `json_escape_utf8` valida sequências UTF-8 (rejeita overlong, surrogates e > U+10FFFF) e substitui bytes inválidos por U+FFFD (`EF BF BD`), garantindo JSON válido mesmo se um detalhe vier em página ANSI.
- 23 campos por linha: `path`, `sha256`, `verdict`, `detail`, `hash_database_label`, `skipped`, `transient_error`, `yara_match`, `yara_rules`, `pe`, `pe_64bit`, `pe_section_count`, `pe_entry_point_rva`, `pe_overlay_bytes`, `pe_heuristic_score`, `pe_high_entropy_sections`, `pe_suspicious_import_count`, `pe_max_section_entropy`, `pe_observations`, `authenticode`, `signature_detail`, `quarantined`, `quarantine_path`.

### 2.5 Interface gráfica (`src/gui_win32.cpp`)
- Versão e título vindos de `include/aegis/version.hpp` (`AEGIS AV 0.4.0`).
- Threads de trabalho com `try/catch (std::exception)` e `catch (...)`; falha ao criar thread é reportada e o estado dos botões é restaurado.
- Fechamento durante tarefa ativa: `WM_CLOSE` solicita parada, desabilita controles e só destrói a janela após `kDoneMessage`; `WM_DESTROY` junta a thread e libera payloads pendentes de `kLogMessage`/`kStatusMessage` com `PeekMessage(PM_REMOVE)`.
- Nenhuma thread toca controles Win32 diretamente: tudo por `PostMessage` (`kLogMessage`, `kStatusMessage`, `kDoneMessage`).
- Status mostra o que está sendo analisado, se o monitor está ativo/parado, e o resumo separa analisados, detecções confirmadas, suspeitas (heurística), ignorados, erros e quarentena. Avisos do monitor aparecem como `[AVISO DO MONITOR]`.
- Botões: **Analisar pasta**, **Monitorar pasta**, **Parar**, **Abrir quarentena**, caixa **Quarentena automática (hash exato / YARA)** (desmarcada por padrão).

### 2.6 CLI (`src/main.cpp`)
- Versão de `version.hpp`; comandos `scan`, `hash`, `restore`, `version` e ajuda.
- Validação: opções desconhecidas → 64; valor ausente → 64; `--yara-bin` e `--yara-rules` precisam andar juntos → 64; `--max-mb` precisa ser inteiro positivo → 64; `scan` sem alvo → 64.
- Códigos de saída: 0 (sem detecções nem erros), 10 (detecções confirmadas), 2 (erro de execução, banco inválido/ausente, falha de relatório, `analysis_incomplete`), 64 (linha de comando inválida).
- `SetConsoleOutputCP(CP_UTF8)` e caminhos Unicode em `std::filesystem::path` (wide) do início ao fim; captura de exceções no `wmain`.

### 2.7 Build (`CMakeLists.txt`)
- `project(AegisAV VERSION 0.4.0)`; `static_assert` em `scanner.cpp` compara `kVersionUtf8` com `AEGIS_CMAKE_VERSION` (build falha se divergirem).
- Flags em todos os alvos, inclusive testes: `/W4 /permissive- /EHsc /utf-8 /sdl /guard:cf /GS /Zc:__cplusplus`; link `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf`.
- Novos alvos: `aegis_quarantine_tests`; novas fontes em `aegis_core`: `src/report.cpp`; diretório `src` como include privado (`path_util.hpp`).
- `config/` e `rules/` copiados para a pasta de saída no pós-build.

## 3. Arquivos modificados / criados

Modificados:
- `CMakeLists.txt`
- `include/aegis/watcher.hpp`
- `include/aegis/quarantine.hpp`
- `include/aegis/types.hpp` (campo `transient_error`)
- `include/aegis/scanner.hpp` (contadores `suspicious`, `quarantined`)
- `src/watcher_win.cpp`
- `src/quarantine_win.cpp`
- `src/scanner.cpp`
- `src/gui_win32.cpp`
- `src/main.cpp`
- `src/yara_runner_win.cpp`
- `tests/core_tests.cpp`
- `tests/watcher_tests.cpp`
- `README.md`
- `CHANGELOG.md`

Criados:
- `src/path_util.hpp`
- `src/report.cpp`, `include/aegis/report.hpp`
- `tests/quarantine_tests.cpp`
- `docs/RELATORIO-0.4.0.md` (este arquivo)

Revisados sem alteração de lógica: `src/pe_analyzer.cpp`, `src/hash_win.cpp`, `src/hash_db.cpp`, `src/signature_win.cpp`, `include/aegis/version.hpp` (já estava 0.4.0), `config/threats.sha256`, `rules/yara/aegis_test_eicar.yar`.

## 4. Funcionalidades adicionadas

- Restauração de itens em quarentena (`restore_quarantined_file` e `aegis.exe restore`).
- Quarentena transacional com verificação de integridade, sidecar validado, rollback, ACL protegida e recusa de locais críticos/reparse points.
- Monitor de pasta com debounce, gate de estabilidade, coalescência, retentativas, cancelamento, desligamento ordenado e reconciliação.
- Veredito `analysis_incomplete` e campo `transient_error`.
- Relatório JSONL estruturado com 23 campos e escape UTF-8 seguro.
- Suíte de testes de quarentena/restauração e ampliação das suítes core e watcher.

## 5. Testes executados e resultados

Ferramentas: Visual Studio 18 Build Tools (MSVC 19.52, Windows SDK 10.0.26100.0), CMake 4.3.1, gerador "Visual Studio 18 2026", configuração x64.

### 5.1 Compilação
- `cmake -S . -B build -A x64` → configuração concluída.
- `cmake --build build --config Release` → **êxito, 0 erros, 0 warnings** (com `/W4`, sem supressões).
- Verificação dos binários: `aegis.exe`, `aegis_gui.exe`, `aegis_tests.exe`, `aegis_watcher_tests.exe`, `aegis_quarantine_tests.exe` são PE32+ x64 (`magic 0x20B`), `DllCharacteristics = 0xC160` → ASLR (`DYNAMIC_BASE` + `HIGH_ENTROPY_VA`), DEP (`NX_COMPAT`) e CFG (`GUARD_CF`) ativos.

### 5.2 Testes automatizados (`ctest --test-dir build -C Release --output-on-failure`)
| Teste | Conteúdo | Resultado |
| --- | --- | --- |
| `aegis_core_tests` | 140 verificações em 11 seções (ver abaixo) | **Passou** |
| `aegis_watcher_tests` | 10 cenários de monitoramento | **Passou** (~12 s) |
| `aegis_quarantine_tests` | 11 cenários de quarentena/restauração | **Passou** (~0,2 s) |

Core (`tests/core_tests.cpp`): SHA-256 (vetor `abc`, vazio, limite de tamanho, arquivo ausente, cancelamento, múltiplos buffers); banco de hashes (comentários, maiúsculas/minúsculas, separador espaço, hash inválido/curto → rejeitado sem entradas parciais, banco ausente); validação de hash; detecção confirmada por hash; alvo ausente → `scan_error` transitório; arquivo grande → `skipped`; PE suspeito (RWE + entry point fora de seção) → `suspicious` sem detecção e sem quarentena; falha de YARA → `analysis_incomplete`; PE32+ e PE32 válidos; imports de injeção em PE32 e PE32+; PE truncado em cada estágio, seções zero, magic inválido, cabeçalho opcional curto; offsets inválidos; overflow de campos de 32 bits (range bruto, RVA virtual, entry point, SizeOfImage, SizeOfHeaders, diretório de imports); descritor de imports não terminado; entropia baixa/alta e peso de packer; caminhos Unicode (SHA-256, banco, varredura de diretório, PE); exclusão do subtree de quarentena; callback que lança exceção; relatório JSONL (escape, UTF-8 inválido → U+FFFD, caminhos Unicode, campos PE/Authenticode/quarentena, erro de escrita).

Watcher (`tests/watcher_tests.cpp`): varredura inicial + arquivo novo (e arquivo inalterado não é reanalisado); arquivo modificado; renomeado (incluindo criar-e-renomear rápido); rajada de eventos duplicados coalescida em uma única varredura; arquivo bloqueado → `scan_error` após retentativas e recuperação após desbloqueio; arquivo escrito lentamente → uma única varredura com conteúdo completo; diretório de quarentena excluído; caminhos Unicode; cancelamento durante a varredura inicial (retorno ≤ 3 s, sem `watch_status`); encerramento durante monitoramento ativo (retorno ≤ 3 s). Cada cenário usa diretório temporário único com PID + timestamp + contador e limpeza com retentativas.

Quarentena (`tests/quarantine_tests.cpp`): movimentação + integridade + restauração (inclusive pelo sidecar); hash incorreto e hash malformado; falha de metadados (hook) → origem intacta e cofre vazio; falha de verificação da cópia (hook); recuperação após falha (retentativa + restauração); arquivo bloqueado; diretório inválido (cofre é arquivo, origem é diretório, origem/cofre vazios, origem ausente); reparse points (junção como cofre; symlink de arquivo como origem quando o sistema permite criá-lo); proteções da restauração (não sobrescreve destino existente, rejeita cópia adulterada, rejeita metadados malformados, rejeita extensão inválida); locais protegidos do Windows (recusa quarentena em `C:\Windows` e recusa restauração forjada para `C:\Windows`); caminhos Unicode.

Estabilidade:
- `aegis_watcher_tests.exe` repetido 20 vezes consecutivas: **20/20 aprovações** (antes da correção: ~7 de 15 falhavam).
- `aegis_quarantine_tests.exe` repetido 10 vezes consecutivas: **10/10 aprovações**.

### 5.3 CLI (execução manual verificada)
- `aegis.exe version` → `AEGIS AV 0.4.0` (código 0).
- `aegis.exe hash abc.bin` → `ba7816bf…0015ad  <caminho>` (código 0).
- `aegis.exe scan abc.bin --db <inexistente>` → `Database error: …` (código 2).
- `aegis.exe scan <pasta> --db <base com hash> --report <arquivo>` → resumo `scanned=2, detections=1, …`, código 10; relatório JSONL lido pelo `json` do Python 3.14: 2 linhas, 23 chaves, caminho Unicode preservado, PE e Authenticode corretos.
- `aegis.exe bogus` / `aegis.exe scan` → uso + código 64.
- `aegis.exe scan <arquivo> --quarantine --quarantine-dir <cofre>` → `[malicious]`, `Quarantined: …\<GUID>.qtn`, cofre com `.qtn` + `.qtn.json`, código 10.
- `aegis.exe restore <GUID>.qtn` → `Restored: …`, arquivo original de volta com o mesmo conteúdo, cofre vazio, código 0.

### 5.4 GUI (verificação de fumaça)
- `aegis_gui.exe` iniciado: processo vivo, título `AEGIS AV 0.4.0 — Segurança do Windows`.
- `CloseMainWindow()` → janela fechou, processo terminou com código 0.
- Não há teste automatizado que clique nos botões (o seletor de pastas é um diálogo nativo modal); o caminho de fechamento durante tarefa ativa foi validado por revisão de código e é exercitado indiretamente pelo teste de encerramento do watcher (o mesmo fluxo `stop_requested` + join).

## 6. Warnings

Nenhum. Compilação Release x64 com `/W4 /permissive- /EHsc /utf-8 /sdl /guard:cf` e zero supressões: **0 warnings, 0 erros**.

## 7. Limitações conhecidas (documentadas e assumidas)

1. **User Mode apenas**: o monitor não bloqueia execução; malware pode rodar antes ou sem ser escaneado. Não há minifilter, callbacks de kernel, PPL, ELAM, ETW-Ti ou proteção em tempo real.
2. **Janela de eventos**: arquivos criados e apagados mais rápido do que o pipeline (debounce 180 ms + estabilidade 140 ms) podem não ser vistos; a reconciliação de 1 s reduz, mas não elimina, essa janela. O monitor para quando o processo encerra.
3. **Reparse points não são seguidos**: conteúdo atrás de junções/symlinks não é escaneado por esse caminho.
4. **`config\threats.sha256` continua sem indicadores** (apenas comentários) — não foram inventados hashes. Sem indicadores, a única detecção confirmada possível é via YARA externo.
5. **YARA não é embutido**; `yara64.exe` precisa ser fornecido pelo usuário. Nos testes automatizados apenas o caminho de falha (`analysis_incomplete`) é exercitado; um YARA real não estava instalado na máquina.
6. **Authenticode** usa apenas cache de revogação (`WTD_CACHE_ONLY_URL_RETRIEVAL`), sem rede.
7. **Quarentena/restauração**: cofre não é criptografado nem compactado; timestamps, atributos e fluxos alternados (ADS) não são preservados; arquivos em `Windows`, `Program Files`, `Program Files (x86)` e `ProgramData` são recusados pela quarentena e pela restauração automáticas (tratar manualmente); a restauração não sobrescreve arquivos existentes; a restauração não está disponível na GUI (somente CLI); EFS/arquivos em uso podem falhar e virar `scan_error`.
8. **Reconciliação** percorre a árvore a cada 1 s (apenas metadados); em árvores muito grandes ou volumes de rede isso pode ser perceptível.
9. **Sem teste automatizado de clique na GUI** (diálogo nativo de pasta); verificação de fumaça limitada a abrir e fechar.
10. **A pasta de quarentena padrão fica ao lado do executável** (`<pasta do exe>\quarantine`); se o executável estiver em local gravável por usuários não confiáveis, escolha outro diretório com `--quarantine-dir`.

## 8. Recursos que continuam planejados (não implementados nesta versão)

- Minifilter de kernel / bloqueio pré-execução (exige driver assinado, VM de teste e arquitetura própria — fora do escopo 0.4.0).
- Proteção em tempo real de processos, memória e rede; ETW-Ti; sandbox; rollback.
- Reputação em nuvem e atualização automática de assinaturas/regras (com verificação de proveniência e assinatura).
- Serviço privilegiado, proteção contra adulteração e registro no Windows Security Center.
- YARA embutido (libyara) ou gerenciamento de regras pela GUI.
- Restauração pela GUI, criptografia/compactação do cofre, preservação de timestamps/ACL/ADS, lista de exclusões/whitelist.
- Varredura agendada e modo de varredura rápida.

## 9. Critério final de aprovação

| Critério | Situação |
| --- | --- |
| Compila em Release x64 | Sim (0 erros, 0 warnings) |
| Todos os testes aplicáveis passam | Sim (3/3 via CTest; watcher 20/20; quarentena 10/10) |
| Watcher detecta arquivos novos com confiabilidade | Sim (causa raiz corrigida; 20 execuções consecutivas aprovadas) |
| Quarentena preserva integridade dos arquivos | Sim (transacional, verificada por testes de falha e restauração) |
| GUI encerra corretamente | Sim para janela ociosa (fumaça); caminho ocupado validado por código + teste de encerramento do motor |
| CLI funciona | Sim (todos os comandos verificados) |
| Relatórios válidos | Sim (JSONL validado por parser externo) |
| Documentação corresponde ao código | Sim (README, CHANGELOG e este relatório) |
| Sem bugs críticos conhecidos não documentados | Sim (limitações acima documentadas) |

Ressalva honesta: a validação é a de um antivírus **User Mode** com banco de assinaturas vazio e sem YARA real instalado; as detecções confirmadas dependem de indicadores fornecidos pelo usuário. Não há garantia de proteção em tempo real contra malware real.
