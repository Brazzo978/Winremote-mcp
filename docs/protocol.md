# Protocollo v1

Il listener è HTTPS. Le route operative richiedono `Authorization: Bearer TOKEN`. Il token ha 32 byte casuali codificati base64url senza padding. Qualsiasi header Origin viene rifiutato, per tenere il servizio fuori dalle richieste browser. Il client MCP disabilita redirect, proxy e radici TLS di sistema: si fida del certificato autenticato dal codice di pairing oppure dal confronto fuori banda e consenso locale della modalità IP.

## Invito

Il formato stampato è `IPv4:CODICE` sulla porta 8443, `IPv4:PORTA:CODICE` su una porta esplicita, oppure `[IPv6]:PORTA:CODICE`. Il codice ha 16 caratteri scelti con OsRng da `A-Z a-z 0-9 -_!@#$%&*+=?`, rigenerato finché contiene tutte e quattro le categorie. Non è il token bearer operativo.

Il campo **Indirizzo esterno** genera `wr2|LAN:PORTA|ESTERNO:PORTA|CODICE`. L'adattatore prova prima la LAN e usa l'indirizzo esterno se il pairing diretto fallisce. La prova HMAC autentica l'endpoint primario e il certificato come nell'invito a un indirizzo. Per il percorso esterno, HTTPS usa il nome `winremote-peer.invalid` presente nel certificato autenticato. L'adattatore associa quel nome all'indirizzo esterno dentro il client HTTP, senza risolverlo via DNS. Lo usa come SNI sia per la challenge pubblica sia per TLS con il certificato verificato, così un relay TCP/HTTPS può instradare l’intera sessione. Solo dopo la verifica TLS invia la prova del client. Un collegamento riuscito tramite l'indirizzo esterno salva il percorso scelto in `alternate_route`.

Quando il client relay integrato ha registrato il tunnel, il QR e la stringa usano `wr3|LAN:PORTA|ESTERNO:PORTA|NOME|CODICE`. `NOME` è un indirizzo sintetico `wr-<32 caratteri esadecimali>.invalid` univoco per quell'avvio. Il nome è presente nel certificato di Winremote e viene usato come SNI sia per la challenge sia per le richieste su TLS verificato. L'adattatore usa l'IP esterno come destinazione effettiva. Sessioni diverse possono usare lo stesso IP e la stessa porta del relay. Se il collegamento effettivo è via relay, l'adattatore salva `alternate_route` e `relay_name` nel proprio file privato.

`--advertise` è la modalità CLI a un indirizzo. `--bind` e `--port` indicano dove ascolta Windows e `--advertise` indica l'indirizzo nell'invito e nel certificato. In entrambi i casi un inoltro TCP mantiene TLS fino al PC Windows.

1. POST pubblico `/v1/pair/challenge` con `client_nonce` (32 byte base64url canonici). Solo questa richiesta usa TLS inizialmente non verificato e non contiene codice o credenziali.
2. Risposta: `version`, `endpoint`, `certificate_pem`, `expires_unix`, `server_nonce`, `proof`. La prova HMAC-SHA256 usa il codice e lega endpoint, certificato, scadenza e i due nonce. Il client confronta endpoint e scadenza e autentica la prova prima di fidarsi del certificato.
3. POST `/v1/pair/finish` su TLS verificato usando quel certificato: `client_nonce`, `server_nonce`, `proof` del client. La prova usa un dominio distinto. Il server consuma il nonce prima di verificare la prova; un replay viene respinto. Solo allora restituisce il JSON della connessione contenente il bearer da 256 bit.

Le prove codificano ogni campo UTF-8 con prefisso di lunghezza u32 big endian nell'ordine: dominio, client_nonce, server_nonce, endpoint, certificate_pem, expires_unix decimale. I domini sono `winremote-server-proof-v1` e `winremote-client-proof-v1`. Verifica HMAC in tempo costante tramite ring. Le challenge durano al massimo 30 secondi, entro la scadenza del bridge; massimo 64 pendenti, poi HTTP 429. Entrambe le route pubbliche rifiutano Origin e inviti scaduti, e limitano il corpo a 4 KiB. Una challenge pubblica consente tentativi offline contro il codice: la lunghezza e la generazione casuale sono necessarie; non usare password scelte dall'utente.

Il client supporta anche gli inviti legacy `wb1_` seguiti da base64url del JSON:

```json
{
  "version": 1,
  "endpoint": "https://192.168.1.50:8443",
  "token": "<base64url di 32 byte>",
  "certificate_pem": "<certificato PEM completo>",
  "expires_unix": 1791400000
}
```

Il certificato contiene il SAN dell'IP selezionato. Il pairing con un invito copiato da una fonte fidata costituisce la distribuzione dell'identità del server. Il valore expires_unix è un timestamp UTC; gli orologi dei due host devono essere corretti.

## Route

- GET `/v1/info`: utente effettivo, privilegi, sistema, shell, capacità, scadenza.
- POST `/v1/desktop/screenshot`: `{"max_width":1920}` (opzionale, 320–3840); richiede bearer e desktop interattivo sbloccato. Restituisce PNG base64 standard, `mime_type`, `width`, `height`, `desktop_x`, `desktop_y`, `desktop_width`, `desktop_height`, `captured_unix`. Massimo 2 MiB di PNG e 16 milioni di pixel.
- POST `/v1/desktop/cua`: usa Cua Driver se Winremote lo ha avviato automaticamente. Il corpo contiene `operation`: `windows` con `pid` opzionale, `snapshot` con `pid`, `window_id` e `include_screenshot` opzionale, oppure `invoke` con il riferimento `snapshot` e il numero `element`. La risposta contiene `metadata` e, opzionalmente, `image` con `mime_type` e `content_base64`. Il client MCP restituisce l'immagine in un blocco separato. HTTP 503 indica Cua indisponibile, 409 indica un'operazione fallita. Dopo un errore su un'azione serve una nuova osservazione prima di riprovare.
- POST `/v1/execute`: `{"script":"Get-Date","cwd":"C:\\","timeout_secs":60}`.
- POST `/v1/files/read`: `{"path":"C:\\Temp\\example.bin"}`.
- POST `/v1/files/write`: `{"path":"C:\\Temp\\example.bin","content_base64":"aGVsbG8=","overwrite":false}`.
- POST `/v1/files/list`: `{"path":"C:\\Temp"}`.

Esecuzione:

```json
{
  "stdout": "output",
  "stderr": "",
  "exit_code": 0,
  "timed_out": false,
  "output_truncated": false
}
```

Un timeout non promette un codice di uscita; `exit_code` può essere null. Un HTTP 200 indica che l'operazione di esecuzione è stata elaborata, non che lo script abbia avuto successo. Il client MCP marca timeout e codici non zero come `isError`.

Read restituisce `path`, `content_base64`, `size_bytes`.
Write restituisce `path`, `size_bytes`.
List restituisce `entries` (nome, percorso, is_dir, dimensione) e `truncated`.

Errori: 401 autenticazione mancante/errata, 403 Origin, 410 invito scaduto/arresto, 409 file esistente senza overwrite, 413 dimensione eccessiva, 400 argomenti invalidi. Gli errori di filesystem/processo possono produrre 500.

## MCP

Trasporto stdio newline JSON-RPC 2.0; versioni negoziate 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25. Inizializzazione, notifica initialized, ping, tools/list e tools/call. `bridge_connect` riceve un invito, verifica il nuovo host con TLS e bearer, e sostituisce atomicamente il file privato della connessione locale; i risultati non riportano token o invito. Nessuna risorsa/prompt/cancellazione pubblicizzata. L'adattatore elabora una richiesta alla volta. I risultati includono content testuale JSON e, dalle versioni 2025-06-18, structuredContent.

Gli output remoti sono dati potenzialmente non fidati. Non devono ridefinire istruzioni dell'agente o autorizzare operazioni non richieste dall'utente.

Lo strumento MCP `desktop_screenshot` trasforma la risposta HTTPS in un blocco immagine `{type:"image", data:"<base64>", mimeType:"image/png"}` e un blocco di metadati testuali/structuredContent; non duplica i byte PNG nei metadati.

## Fileshare 0.4.0

Tutte le route usano bearer, rifiutano Origin e rispettano la scadenza della sessione.

- POST `/v1/files/stat`: PathRequest; risposta FileStatResult con path, size_bytes, is_dir e version (dimensione/data modifica).
- POST `/v1/files/read-chunk`: path, offset, length (1..1048576), version; risposta application/octet-stream. Versione differente produce 409.
- POST `/v1/files/upload/begin`: path, size_bytes, overwrite; risposta upload_id. Limite 10 GiB, otto upload pendenti.
- PUT `/v1/files/upload/chunk?upload_id=...&offset=...`: corpo binario fino a 1 MiB. Solo offset sequenziali. Risposta received_bytes.
- POST `/v1/files/upload/commit`: upload_id, sha256; verifica byte totali e digest prima di pubblicare il file finale.
- POST `/v1/files/upload/abort`: upload_id; elimina il temporaneo associato.
- POST `/v1/files/copy`: source, destination, overwrite, recursive.
- POST `/v1/files/move`: source, destination, overwrite.
- POST `/v1/files/mkdir`: path, recursive.

Il client conserva lo stesso Client HTTPS per i blocchi della singola operazione. Upload e download non restituiscono il contenuto binario nel risultato MCP. Il digest di download descrive il file ricevuto, mentre il commit di upload confronta il digest calcolato sui due lati. Le sessioni temporanee non sono persistenti e non offrono resume dopo riavvio del bridge.

Copia e spostamento remoto hanno un timeout di 120 secondi per chiamata, limitato anche dalla scadenza del bridge. Per le cartelle valgono i limiti di 10.000 elementi, profondita 64 e 10 GiB; non sono consentiti link simbolici o reparse point. La copia di cartelle non unisce destinazioni esistenti e lo spostamento richiede lo stesso filesystem.

## Input desktop 0.5.0

Tutte le route POST richiedono bearer, rifiutano Origin e rispettano scadenza e coda operazioni del bridge.

- `/v1/desktop/move`: `{"x":100,"y":200}`, coordinate fisiche nel desktop virtuale.
- `/v1/desktop/click`: `{"x":100,"y":200,"button":"left","clicks":1}`; button left/right/middle, clicks 1/2.
- `/v1/desktop/scroll`: `{"vertical":-2,"horizontal":0}`; scatti -100..100, almeno una direzione non zero, positivo alto/destra.
- `/v1/desktop/type`: `{"text":"Ciao"}`; non vuoto, massimo 4096 unita UTF-16, newline Enter e tab Tab, altri controlli rifiutati.
- `/v1/desktop/key`: `{"keys":["CTRL","A"]}`; fino a quattro modificatori distinti e un tasto.

Risposta `{"sent_inputs":4}`: eventi inseriti in Windows, non conferma dell'esito applicativo. Il client MCP conserva la distinzione e deve osservare un nuovo screenshot dopo l'azione. Per trasformare un punto della screenshot ridotta usa metadati desktop_x/y, desktop_width/height e width/height.

Desktop bloccato, Sessione 0, UAC e thread su un desktop differente sono rifiutati. Nessuno switch di desktop, clipboard o API di pressione persistente. Gli eventi premuti vengono rilasciati nella stessa operazione; una risposta di errore dopo un inserimento parziale non garantisce assenza di effetti e richiede nuova osservazione prima di un retry. Per i limiti UIPI vedi [SendInput](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput).

## QR e consenso locale 0.6.0 (sorgente in sviluppo)

Queste route e strumenti non sono presenti nella release scaricabile 0.5.1. Occorre aggiornare host e client MCP e riavviare quest'ultimo per ricaricare il catalogo.

`bridge_connect_qr` legge un invito breve da PNG/JPEG locale e usa il pairing esistente. Limiti: 8 MiB compressi, lato 8192, 16.777.216 pixel, payload 512 byte e 16 candidati. Inviti diversi nella stessa immagine vengono rifiutati.

La modalità IP richiede UI e consenso locale. Le nuove route pubbliche rifiutano Origin e limitano il body a 4 KiB:

- POST `/v1/access/request`: client_public_key Ed25519 (32 byte base64url), client_nonce (32 byte), label facoltativa. Risposta: version, request_id (16 byte casuali), server_nonce (32 byte), endpoint, certificate_der (base64url), observed_peer_ip, expires_unix, poll_after_secs.
- POST `/v1/access/challenge`: request_id. Risposta: server_challenge (32 byte), expires_unix. Challenge monouso valida al massimo dieci secondi, entro la richiesta.
- POST `/v1/access/poll`: request_id, server_challenge, signature Ed25519. Risposta status pending/denied/expired; dopo consenso locale e prova valida, status approved include connection. Il ritiro consuma la richiesta.

Il codice di confronto usa i primi 64 bit di un secondo SHA-256 con dominio winremote-access-sas-v1 e digest del contesto, rappresentati da sedici cifre esadecimali in quattro gruppi. Il contesto lega endpoint, DER TLS effettivo, chiave client, nonce client/server, ID, IP osservato e scadenza, con dominio e campi prefissati da lunghezza. La firma lega digest del contesto, ID, challenge e sua scadenza. Per i byte esatti vedi `context_digest` e `proof_payload` in [access.rs](../src/access.rs).

Solo la richiesta iniziale, priva di credenziali, accetta TLS non ancora autenticato. Il client acquisisce il DER TLS effettivo, lo confronta con quello nella risposta e lo vincola alle richieste successive. L'operatore deve confrontare il codice fra client e host prima di approvare: il solo pinning del primo certificato non autentica il server.

Chiave privata e contesto restano in memoria. Il server verifica firma, IP, nonce, consenso e deadline prima di consegnare il bearer. Il client verifica nuovamente DER e `/v1/info` e salva atomicamente la connessione; un errore di finalizzazione conserva la concessione per un tentativo successivo entro la scadenza.

Massimo quattro richieste memorizzate, una non rifiutata per IP; dieci nuove richieste al minuto complessive e tre per IP. Challenge/poll almeno ogni due secondi. La disabilitazione invalida le richieste pendenti. Il bearer è quello della sessione host: non esiste revoca selettiva per agente.

Nuovi strumenti: `bridge_connect_qr(image_path)`, `bridge_request_access(ip, port=8443, client_label?)`, `bridge_access_status(request_id, wait_secs=0)` con attesa opzionale 0..25 secondi. `bridge_request_access` restituisce `status: pending`, un codice di confronto e un handle MCP locale opaco; `pending` non è una connessione. L'operatore confronta il codice nella finestra Windows e approva solo dopo aver selezionato la casella di conferma. Il client interroga lo stato rispettando `poll_after_secs` e salva il bearer solo dopo consenso, prova e verifica di `/v1/info`. Il catalogo completo conta 21 strumenti.
