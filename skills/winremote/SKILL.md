---
name: winremote
description: Guida l’utente nel collegare un PC Windows a Hermes Agent con un QR o un invito WinRemote e nell’usare gli strumenti MCP per la diagnosi o il controllo richiesti.
---

# Collegare il PC

Se l’utente chiede come iniziare, guidalo dal PC che vuole controllare. Fagli aprire WinRemote, tenere aperta la finestra del bridge, scegliere **Salva PNG…** e allegare il PNG in una chat privata con Hermes. Chiedigli che cosa vuole verificare solo se non lo ha già detto.

Se mancano gli strumenti WinRemote, indica come registrare il server MCP stdio sul computer che esegue Hermes e come provarlo con `hermes mcp test winremote`. La guida pubblica è in `docs/hermes.md` del repository `Brazzo978/Winremote-mcp`. Per gli inviti con relay usa l’adattatore 0.7.1 o successivo.

1. Per un QR usa `bridge_connect_qr` con `image_path` impostato al percorso assoluto dell’immagine PNG/JPEG allegata **al messaggio corrente**, leggibile dal processo MCP. Se Hermes vede solo una descrizione o l’allegato è inaccessibile, chiedi il PNG originale come file o un percorso condiviso. Evita di indovinare il codice o di selezionare l’ultimo QR trovato nella cache.
2. Se l’utente fornisce l’invito testuale usa `bridge_connect`. Se chiede l’approvazione sul PC, usa l’IP LAN e la porta comunicati (8443 se omessa) con `bridge_request_access`, mostra il codice di confronto e attendi l’approvazione sul PC con `bridge_access_status`. Mantieni privati QR, invito e credenziali.
3. Dopo un pairing riuscito, chiama `windows_info`. Comunica all’utente che la connessione è attiva e usa privilegi e capacità restituiti per il lavoro richiesto. Se il pairing fallisce, fermati prima di chiamare strumenti sul PC: il file di connessione può puntare ancora al PC precedente.
4. Per una diagnosi usa le letture pertinenti alla richiesta. Per esempio, per lo spazio libero su C: chiama `powershell_execute` con lo script `(Get-PSDrive -Name C).Free` e `cwd` impostato a `C:\`. Il risultato è in byte. Quando `desktop_backends` include Cua, puoi individuare una finestra con `desktop_windows` e leggerla con `desktop_window_snapshot`. Verifica con un nuovo snapshot l’effetto di ogni azione. I percorsi remoti sono quelli di Windows, i percorsi locali di upload e download sono quelli del processo MCP.

Se l’utente vuole disconnettere il PC, indicagli **Arresta bridge** nella finestra Windows. Il prossimo avvio genera un nuovo invito.
