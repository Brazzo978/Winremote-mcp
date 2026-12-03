# Relay VPS per Winremote

Un relay collega più PC Windows a Hermes, Codex o un’altra harness attraverso la stessa porta pubblica. Il PC Windows apre il tunnel in uscita. Winremote crea un nome temporaneo per ogni sessione e lo inserisce nell’invito insieme agli indirizzi LAN ed esterno. Il relay usa questo nome per scegliere il tunnel. Gli strumenti MCP e il codice dell’invito sono gli stessi della modalità LAN. [Proxy HTTPS in frp](https://gofrp.org/en/docs/examples/vhost-http/)

## PC Windows

Avvia l’EXE 0.7.1 per Windows x64. Usa una VPS con un certificato attendibile da Windows, valido per il suo indirizzo IP. Per usare un certificato autofirmato prepara la build descritta nella sezione [Compilazione dell’EXE](#compilazione-dellexe). Nel campo **Indirizzo esterno** inserisci l’IP della VPS. Con il solo IP viene usata la porta **48443**. Se la porta è diversa, inserisci `IP:porta`. Incolla il **Token privato del relay**, se richiesto, e premi **Applica**. Quando l’attività indica che il relay è connesso, condividi il QR o la stringa aggiornati con l’agente. Il token del tunnel serve sul PC Windows per aprire il tunnel. L’agente riceve soltanto il normale codice di pairing dentro l’invito.

Usa un adattatore MCP aggiornato anche sul lato agente. L’adattatore prova prima la LAN e usa il relay se il pairing diretto fallisce. Quando arresti Winremote, si chiudono il tunnel e l’accesso a Windows. Se usi un normale inoltro TCP, puoi lasciare vuoto il campo del token.

## VPS

Copia la cartella [deploy/relay](../deploy/relay) sulla VPS. In questo esempio l’indirizzo pubblico è `203.0.113.20` e la porta esposta è **48443/TCP**. Sostituisci l’IP con quello della VPS e rendi raggiungibile questa porta in base alla configurazione del provider.

~~~sh
cd deploy/relay
umask 077
mkdir -p tls
openssl rand -hex 32 > relay-token.txt
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -subj '/CN=Winremote relay' -addext 'subjectAltName=IP:203.0.113.20' \
  -keyout tls/server.key -out tls/server.crt
docker compose config -q
docker compose run --rm --no-deps relay verify -c /etc/frp/frps.toml
docker compose up -d
~~~

Consegna il token ai soli operatori autorizzati a registrare tunnel. Conserva la chiave privata del certificato sulla VPS. L’immagine Docker richiede TLS a `frpc`, usa un filesystem in sola lettura e pubblica una sola porta TCP. [Riuso delle porte in frp](https://gofrp.org/en/docs/features/common/server-manage/)

## Compilazione dell’EXE

Usa i file `frpc.exe` e `LICENSE` dell’[archivio Windows x64 di frp v0.72.0](https://github.com/fatedier/frp/releases/tag/v0.72.0). Imposta `WINREMOTE_FRPC_PAYLOAD_DIR` sulla directory estratta e compila per Windows x64. La variabile `WINREMOTE_CUA_PAYLOAD_DIR` può essere impostata insieme per includere anche Cua.

Per un relay con certificato autofirmato, imposta `WINREMOTE_RELAY_CERT` con il percorso del certificato pubblico. L’EXE userà quel certificato per verificare l’indirizzo digitato. La build generica usa le CA di sistema.

Per distribuire una copia a operatori fidati, puoi impostare anche `WINREMOTE_RELAY_TOKEN_FILE` con il percorso del file che contiene il token. Questa opzione richiede `WINREMOTE_RELAY_CERT`. Nell’EXE privato il campo del token sparisce e basta digitare l’IP. Il token è recuperabile dal binario, quindi tieni questa copia fuori dalle release pubbliche e dai repository.
