# Collegare un PC Windows a Hermes tramite QR

Dopo la configurazione iniziale puoi allegare il QR in chat e scrivere «Controlla quanto spazio libero ho sul disco C:». Hermes usa il QR per collegarsi e legge lo spazio sul PC Windows. La skill gli spiega anche come accompagnarti dal primo avvio alla disconnessione.

Servono due componenti. Sul **PC Windows da controllare** gira il bridge che mostra il QR. Sulla **macchina che esegue Hermes** gira il client WinRemote in modalità MCP. Il client deve poter raggiungere l’IP e la porta mostrati da WinRemote, normalmente TCP 8443. Per un PC fuori LAN puoi configurare il relay prima di inviare il QR. [Guida relay](relay.md)

Questo vale anche quando scrivi a Hermes da Telegram o quando Hermes gira in un container.

**Vuoi farti guidare da Hermes già durante l’installazione?** Copia il link a questa pagina e incollalo in chat insieme a questa richiesta:

> Aiutami a configurare WinRemote seguendo questa guida. Individua il sistema e il profilo in cui giri, spiegami cosa devo aprire sul PC Windows e guidami fino alla prima diagnosi con il QR.

## 1. Prepara il client sulla macchina di Hermes

Usa la stessa versione su entrambi i lati. Gli esempi qui sotto usano la [release v0.7.1](https://github.com/Brazzo978/Winremote-mcp/releases/tag/v0.7.1). Sul PC controllato, scarica dalla release l’EXE per la tua versione di Windows e verifica il digest con `SHA256SUMS.txt`.

**Hermes su Linux.** La release distribuisce eseguibili Windows. Compila il client nativo dal tag con Git, una toolchain Rust stabile e un compilatore C. Esegui il comando come utente del servizio Hermes. Su Debian o Ubuntu il pacchetto `build-essential` fornisce il compilatore e il linker.

```sh
cargo install --git https://github.com/Brazzo978/Winremote-mcp.git \
  --tag v0.7.1 --locked --root "$HOME/.local" winremote-mcp
"$HOME/.local/bin/winremote-mcp" --version
```

**Hermes su Windows nativo.** Copia l’EXE della stessa release in un percorso stabile, per esempio `C:\Tools\WinRemote\winremote-mcp.exe`. Se Hermes gira in WSL o in un container Linux, prepara il client Linux in quell’ambiente.

## 2. Registra WinRemote in Hermes

Apri il `config.yaml` del profilo Hermes che riceve i tuoi messaggi. Aggiungi la voce `winremote` sotto `mcp_servers`. Se la sezione esiste già, conserva le altre voci. Ecco un esempio Linux per un account che ha home in `/home/utente`. Sostituisci i percorsi con quelli assoluti del tuo account e del tuo profilo.

```yaml
mcp_servers:
  winremote:
    command: /home/utente/.local/bin/winremote-mcp
    args: [mcp, --connection, /home/utente/.hermes/winremote/connection.json]
```

Su Windows nativo puoi usare questo esempio.

```yaml
mcp_servers:
  winremote:
    command: 'C:\Tools\WinRemote\winremote-mcp.exe'
    args: [mcp, --connection, 'C:\Users\TUO_UTENTE\AppData\Local\WinRemote\connection.json']
```

Il client crea `connection.json` al primo pairing. Quel percorso identifica **un solo PC attivo alla volta**. Un nuovo pairing riuscito cambia il PC per tutte le chat che usano quel file. Per utenti o interventi simultanei usa profili con file di connessione distinti.

Dal medesimo profilo esegui `hermes mcp test winremote`. Con l’adattatore 0.7.1 devi vedere **25 strumenti**, tra cui `bridge_connect_qr` e `windows_info`. Questo controllo funziona anche a PC scollegato. Riapri Hermes o riavvia il gateway che riceve le chat per caricare la configurazione. [Configurazione MCP di Hermes](https://hermes-agent.nousresearch.com/docs/user-guide/features/mcp)

## 3. Installa la skill

La skill è [skills/winremote/SKILL.md](../skills/winremote/SKILL.md). Copia il file nella cartella `skills/winremote/` del profilo attivo con il nome `SKILL.md`. Su Linux puoi eseguire questi comandi dalla radice di una copia del repository che contiene questa guida.

```sh
profile_dir="${HERMES_HOME:-$HOME/.hermes}"
install -Dm644 skills/winremote/SKILL.md "$profile_dir/skills/winremote/SKILL.md"
```

Su Windows nativo, dalla stessa copia del repository in PowerShell:

```powershell
$profileDir = if ($env:HERMES_HOME) { $env:HERMES_HOME } else { Join-Path $env:LOCALAPPDATA 'hermes' }
$skillDir = Join-Path $profileDir 'skills\winremote'
New-Item -ItemType Directory -Force $skillDir | Out-Null
Copy-Item -LiteralPath 'skills\winremote\SKILL.md' -Destination $skillDir
```

Puoi anche scaricare il file dal link qui sopra con **Download raw file** e salvarlo nella stessa posizione. Apri una nuova chat e digita `/winremote` per richiamare la skill. [Skill di Hermes](https://hermes-agent.nousresearch.com/docs/user-guide/features/skills)

## 4. Invia il QR e chiedi la prima diagnosi

1. Sul PC da controllare, apri WinRemote e conferma la richiesta di Windows. Lascia aperta la finestra che mostra il QR e la scadenza.
2. Seleziona **Salva PNG…** e invia il PNG come file nella chat privata con Hermes. Il QR dà accesso al PC con i privilegi del bridge fino alla scadenza o all’arresto.
3. Scrivi «Usa questo QR WinRemote e dimmi se sei collegato e con quali privilegi». Hermes passa il percorso locale del PNG a `bridge_connect_qr`, poi verifica il risultato con `windows_info`.
4. Prova «Quanto spazio libero c’è su C:?». Se vuoi terminare la sessione, premi **Arresta bridge** sul PC Windows.

Se devi guidare qualcuno che non conosce il programma, puoi iniziare anche senza QR scrivendo «/winremote Guidami passo passo, sono davanti al PC Windows». Se preferisci l’approvazione sul PC, fornisci a Hermes l’IP del bridge e la porta mostrata nella finestra, confronta il codice mostrato sui due lati e premi **Approva** quando coincide.

## Se qualcosa non funziona

| Sintomo | Cosa verificare |
|---|---|
| La skill risponde ma mancano gli strumenti | Esegui `hermes mcp test winremote` come utente del gateway e nello stesso profilo. Controlla percorso del binario e configurazione caricata. |
| Hermes vede il QR ma il client non trova il file | `image_path` deve essere il percorso assoluto dell’allegato sulla macchina di Hermes. Carica il PNG come documento oppure usa un percorso montato anche nel container del client. |
| Il QR è illeggibile | Usa il PNG originale o uno screenshot nitido, con un solo invito leggibile. Il decoder accetta PNG e JPEG fino a 8 MiB. |
| Il pairing va in timeout | Controlla scadenza, IP, VPN e raggiungibilità della porta dalla macchina di Hermes. La regola firewall automatica del bridge riguarda il profilo Privato e la sottorete locale. |
| Un nuovo invito fallisce dopo una sessione riuscita | Il client conserva la connessione precedente. Ripeti il pairing con l’invito del PC desiderato prima di chiedere altre operazioni. |
