# Guida rapida

Winremote-mcp collega il **PC Windows controllato** al programma che esegue l'agente, per esempio Codex. Scarica la build adatta a ciascun PC. Sul PC Windows x64 controllato, la 0.7.1 include Cua e il relay nello stesso EXE. Sul PC dell'agente serve l'adattatore 0.7.1 in modalità `mcp` per leggere gli inviti del relay. L'adattatore comunica con il bridge via HTTPS e Cua gira sul PC controllato. [Download della release](https://github.com/Brazzo978/Winremote-mcp/releases/tag/v0.7.1)

## 1. Avvia il PC controllato

Con la 0.6.0, fai doppio clic su winremote-mcp.exe e approva UAC: appare una finestra nativa con QR, invito selezionabile, scadenza e pulsanti **Copia invito**, **Salva PNG...**, **Arresta bridge**. Dalla 0.6.1 attività e richieste compaiono nella stessa finestra. La console dedicata si chiude quando la finestra è pronta. L’invito LAN usa il formato IP:CODICE, per esempio 192.168.1.50:Ab7!kP2@qR9#xT4?. Il codice contiene 16 caratteri; l'esempio è fittizio. Non pubblicare invito o PNG: consentono di usare il bridge con i privilegi del processo. Dal terminale, `host --qr` apre la finestra; `host` senza `--qr` resta nella console.

L'avvio con doppio clic sceglie l'IPv4 della route predefinita, ascolta per **un'ora**. Prova la TCP **8443** e, se è occupata o riservata, sceglie una porta libera. La porta effettiva è indicata nella finestra e nell'invito. La regola firewall per quella porta è limitata al profilo **Private** e a **LocalSubnet**. Una VPN o più schede di rete possono far scegliere l'IP sbagliato: in quel caso avvia `host --bind IP_LAN --qr` come spiegato nel [README](../README.md). La regola non apre automaticamente le reti Public. Chiudendo la console, premendo Ctrl+C o chiudendo la finestra termini il bridge; ogni nuovo avvio richiede un nuovo invito.

Per una harness fuori LAN, inserisci l'ingresso TCP già raggiungibile nel campo **Indirizzo esterno (IP:porta)** e premi **Applica**. QR e stringa includeranno entrambe le destinazioni e lo stesso codice. Per scegliere automaticamente il percorso usa l'adattatore con supporto agli inviti a due indirizzi. [Accesso diretto da un'altra rete](../README.md#accesso-diretto-da-unaltra-rete)

## 2. Configura la harness sul PC dell'agente

Usa un server **MCP stdio** chiamato `winremote`. Il programma da avviare è l'EXE Winremote locale con gli argomenti `mcp --connection PERCORSO_ASSOLUTO`. L'adattatore tiene la connessione nel file privato indicato da `--connection`.

### Codex

Copia l'EXE sul PC dell'agente e aggiungi il blocco seguente a `~/.codex/config.toml`, conservando le impostazioni esistenti.

~~~toml
[mcp_servers.winremote]
command = 'C:\Tools\Winremote-mcp\winremote-mcp.exe'
args = ["mcp", "--connection", 'C:\Users\YOUR_USER\AppData\Local\Winremote-mcp\connection.json']
startup_timeout_sec = 10
tool_timeout_sec = 3600
enabled = true
~~~

Sostituisci `YOUR_USER` e il percorso dell'EXE con i percorsi assoluti del PC dell'agente. Usa gli apici singoli TOML per conservare i backslash di Windows. Le stringhe `command` e `args` vanno compilate con percorsi già risolti.

Se hai già `[mcp_servers.winremote]`, aggiorna `command` se cambia il percorso dell'EXE e riusa `--connection`. Ferma il processo MCP prima di sostituire l'EXE, poi ricarica il server o riavvia Codex per leggere il catalogo 0.7.1 di **25 strumenti**. Se usi una lista `enabled_tools`, aggiungi `desktop_windows`, `desktop_window_snapshot` e `desktop_window_invoke` per dare accesso alle operazioni Cua. Per visibilità di sola lettura bastano i primi due. Controlla eventuali esclusioni in `disabled_tools`. [Esempio TOML](../examples/codex-config.toml) · [Configurazione MCP di Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

In alternativa, se usi **Codex CLI**, registralo da PowerShell sul PC dell'agente:

~~~powershell
codex mcp add winremote -- 'C:\Tools\Winremote-mcp\winremote-mcp.exe' mcp --connection "$env:LOCALAPPDATA\Winremote-mcp\connection.json"
codex mcp list
~~~

Il comando CLI espande la variabile d'ambiente in PowerShell prima di salvare il percorso. Dopo la registrazione CLI, imposta anche tool_timeout_sec = 3600 nella tabella winremote del config.toml, come nell'esempio sopra, per consentire operazioni e trasferimenti più lunghi del timeout predefinito. Usa **una** delle due modalità di registrazione per evitare una voce duplicata. La [documentazione ufficiale OpenAI su MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) descrive i server stdio, config.toml e codex mcp add.

### Altre harness MCP

Se il programma accetta la configurazione JSON `mcpServers`, usa l'esempio stdio. Adatta nome e campi al formato della tua harness e imposta i percorsi assoluti del PC dell'agente. Vale anche per una harness che usa un modello DeepSeek. Il processo deve rimanere attivo con stdin e stdout collegati e la harness deve negoziare MCP e leggere `tools/list`. [Esempio JSON](../examples/mcp-stdio.json)

## 3. Connetti l'agente e verifica

Fornisci all'agente l'invito mostrato sul PC controllato e chiedigli `bridge_connect` con `invitation`. Puoi usare anche `bridge_connect_qr` con il percorso assoluto di un PNG o JPEG leggibile sul PC dell'agente. Dopo il pairing verifica la connessione con `windows_info`.

> Usa l’invito o il file QR che ti passo per collegarti via Winremote. Poi esegui `windows_info` e scegli gli strumenti desktop usando `desktop_backends`.

Se vuoi comunicare soltanto l'IP, nella finestra Windows attiva **Ricevi richieste**. Chiedi all'agente `bridge_request_access` con `ip` (porta 8443 per default, oppure la porta indicata nella finestra, `client_label` facoltativa). L'agente mostra il `verification_code` restituito con stato `pending`; confrontalo con quello nella finestra sul PC controllato, controlla IP osservato e privilegi, spunta la casella di conferma e premi **Approva**. Il nome dichiarato non è verificato. L'agente usa quindi `bridge_access_status` con il `request_id` locale; attende almeno `poll_after_secs` fra i controlli e può usare `wait_secs` fra 0 e 25. Finché lo stato è `pending`, non è connesso. Non comunicare password Windows. Le richieste scadono entro 120 secondi; **Rifiuta** o disattivare la ricezione annulla quelle in attesa. I client già collegati restano attivi finché il bridge non si arresta o scade.

Per file grandi usa `file_upload` e `file_download`, fino a **10 GiB** per file. `local_path` è sul PC dell'agente e `remote_path` sul PC controllato. Usa percorsi assoluti, crea prima le cartelle di destinazione e imposta `overwrite: true` solo se vuoi sostituire il file. [Catalogo degli strumenti](../README.md#3-lagente-sceglie-gli-strumenti)

## 4. Scegli il motore desktop

Leggi `desktop_backends` nella risposta di `windows_info` prima di scegliere gli strumenti. Il primo elemento di `desktop_backends` è il preferito.

- **Cua**. Usa `desktop_windows` per ottenere la coppia `pid` e `window_id`. Leggi la finestra con `desktop_window_snapshot`. Imposta `include_screenshot: true` quando ti serve anche l'immagine.
- **Azione in background**. Passa a `desktop_window_invoke` il riferimento `snapshot` più recente e il numero `element`. Il riferimento vale per un'unica azione. Osserva di nuovo la finestra per verificare l'effetto.
- **Fallback Winremote**. Se Cua manca o un'azione non riesce, verifica l'effetto prima di riprovare. Acquisisci un nuovo `desktop_screenshot` per ricavare le coordinate del desktop prima di usare mouse o tastiera. `desktop_read_text` legge il testo accessibile della finestra in primo piano e con `mode: "selection"` legge la selezione.
- **Host senza desktop**. Se `desktop_supported` è `false`, puoi usare PowerShell e gli strumenti file. Gli host precedenti alla 0.6.1 che omettono `desktop_backends` espongono il motore Winremote quando `desktop_supported` è `true`.

Gli strumenti desktop richiedono una sessione Windows interattiva e sbloccata. Le immagini arrivano come blocchi MCP di tipo `image` in `content`. I metadati sono nel blocco di testo JSON e, con i protocolli MCP 2025-06-18 e 2025-11-25, anche in `structuredContent`. [Problemi comuni](troubleshooting.md)
