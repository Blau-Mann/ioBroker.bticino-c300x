# ioBroker.bticino-c300x

**Version 0.2.6 – inoffizieller Alpha-Adapter. Türöffnen ausschließlich über Cloud/SIP; lokale Ruferkennung experimentell.**

Ein eigenständiger ioBroker-Adapter für die ältere BTicino Classe 300X13E mit der Door Entry App, insbesondere Firmware 1.7.19. Er nutzt wahlweise die bestehende BTicino-Cloud mit einem zusätzlichen SIP-Gerät, eine lokale OpenWebNet-Verbindung (TCP 20000) oder beide im Hybridbetrieb. Kein Home Assistant, kein MQTT, kein zusätzliches ioBroker-Skript und keine Firmware-Modifikation. Ein von ioBroker gestarteter, interner Python-Prozess übernimmt SIP und OpenWebNet; die Kommunikation erfolgt nur über eine lokale anonyme Prozess-Pipe. Es wird kein zusätzlicher Webserver oder öffentlicher Port geöffnet.

## Funktionen

- Klingelerkennung: Zustand, Zeitstempel und JSON-Ereignis
- Türöffner über BTicino Cloud/SIP mit ausdrücklich bestätigter Adresse; lokales OpenWebNet-Monitoring ist rein passiv und SHA-256-authentifiziert
- Passiv beobachteter Studio-, Lautlos- und Anrufbeantworter-Status im Hybrid-/Lokalmodus
- Optionaler Cloud-/SIP-Anrufbeantworter: Aus einmal praktisch getestet, Ein experimentell; vollständig getrennt vom Türöffner
- Getrennte lokale und Cloud-Verbindungsanzeige; experimentelle Haustür- und Wohnungstürklingel-Erkennung im LAN
- Türklingel/Türöffner als normale ioBroker-Datenpunkte; VIS kann direkt darauf zugreifen
- Verschlüsselte und geschützte Zugangsdaten über die ioBroker-Instanzeinstellungen
- Beobachtung der Verbindung, erneuter Verbindungsaufbau, Zertifikatstatus
- Optionaler, passiver Türöffner-Lernmodus: 120 Sekunden empfangene SIP-Nachrichten beobachten, ohne ioBroker-Türöffnung
- Automatische Zertifikatsverlängerung beim Adapterstart (optional)
- Türöffner standardmäßig **gesperrt**, erst nach bestätigter Adresse und Klingeltest aktivieren; keine automatischen Öffnungen oder unbestätigten Wiederholungen

**Nicht unterstützt:** Audio, Video, Firmware 2.x/Netatmo, andere Modelle. Parallelbetrieb mit der Door Entry App ist beabsichtigt, muss aber an der eigenen Anlage geprüft werden. Cloud/Hybrid benötigen Internet für die Cloud-Funktionen; im lokalen Modus ist Internet nur für den erstmaligen Abruf des OpenWebNet-Schlüssels notwendig (entfällt bei manuell eingegebenem Schlüssel).

## Voraussetzungen

Linux (ioBroker-LXC oder VM unter Proxmox), Node.js 18+, js-controller 5.0.19+, Admin 6+, Python 3.11+ mit `aiohttp` und `cryptography`. Kein Root-Recht an der Türsprechanlage erforderlich. Die Software läuft als ioBroker-Benutzer; nicht auf dem Proxmox-Hypervisor selbst installieren. Cloud benötigt ausgehende HTTPS/SIP-TLS-Verbindungen, Hybrid/Lokal zusätzlich einen erreichbaren TCP-Port 20000 an der Sprechanlage im privaten Netzwerk. IoBroker-Admin und Datenpunkte durch Benutzerrechte schützen und nicht öffentlich freigeben.

## Installation als Alpha-Testadapter

Zunächst ein Backup der bestehenden ioBroker-Installation erstellen und möglichst eine Testinstanz verwenden. Das Paket ist kein veröffentlichter Stable-Adapter.

Unter Debian 12/13 oder Ubuntu (in dem Linux-System, in dem ioBroker läuft):

```bash
sudo apt update
sudo apt install python3 python3-aiohttp python3-cryptography
/usr/bin/python3 -c 'import sys, aiohttp, cryptography; print(sys.version, aiohttp.__version__, cryptography.__version__)'
```

Falls die Distribution keine passenden Python-Pakete anbietet, alternativ in einem privaten virtuellen Python-Environment die Abhängigkeiten installieren (`python/requirements.txt`) und in der Instanzkonfiguration den absoluten Interpreterpfad auswählen. Der ioBroker-Dienstbenutzer muss das Environment ausführen dürfen. Keine zweite ioBroker-Instanz ist dafür erforderlich.

Die Paketdatei `iobroker.bticino-c300x-0.2.6.tgz` auf den ioBroker-Host kopieren. Für die Installation aus einem lokalen Archiv unterstützt die ioBroker-CLI je nach Version eine URL/Dateiquelle. Zuerst `iobroker help url` prüfen. Beispiel für unterstützte Controller-Versionen:

```bash
iobroker url /tmp/iobroker.bticino-c300x-0.2.6.tgz bticino-c300x
iobroker add bticino-c300x
```

Den ersten Befehl nur mit dem tatsächlichen Dateipfad ausführen; eine Instanz nur anlegen, falls sie nicht bereits beim ersten Befehl angelegt wurde. Das Archiv kann auch über Admin → Adapter → Installation aus eigener Quelle → Datei installiert werden. Nach einer GitHub-Veröffentlichung kann alternativ die öffentliche Repository-URL unter **Adapter → Installation aus eigener Quelle** genutzt werden. **Keine bestehende MQTT-Bridge mit demselben Konto gleichzeitig starten**, um Doppelregistrierungen und mögliche Klingelprobleme zu vermeiden.

## Upgrade von 0.1.x

Die bisherigen Cloud-Einstellungen und Datenpunkte bleiben erhalten. Modus **Cloud** ist Standard. Vor dem Wechsel Sicherung erstellen. Keine zweite Instanz mit derselben Installation parallel starten. Für lokale Ruferkennung den Lernmodus aktivieren. Lernprofile und Registrierung bleiben privat erhalten.

## Upgrade von 0.2.x

Auf einer Classe 300X13E mit Firmware 1.7.19 wurde ein authentifizierter lokaler Öffnungsbefehl trotz korrekt erlernter Adresse abgewiesen. Deshalb ist ab 0.2.2 der lokale Befehlsmodus vollständig entfernt. Der bisherige Hybridmodus wird sicherheitshalber **nur Empfang**: Alte lokale Freigaben werden ignoriert. Für Cloud-Türöffnung und gleichzeitiges lokales Monitoring den neuen Modus **Hybrid (Cloud-Türöffner, Cloud- und lokale Klingel)** ausdrücklich auswählen. Die Cloud-Freigabe, bestätigte Adresse und Typ überprüfen. Während der Lernmodus aktiv ist, bleibt der Türöffner gesperrt. Es gibt keinen automatischen Transportwechsel oder Wiederholungsversuch.

## Betriebsarten

| Modus | Klingel | Öffnen | Internet |
|---|---|---|---|
| Cloud (Standard) | SIP | SIP | erforderlich |
| Hybrid (Cloud-Türöffner) | SIP, zusätzlich gelernte lokale Klingeln | SIP | für SIP / erstmaligen Schlüsselabruf |
| Hybrid (nur Empfang) | SIP, zusätzlich gelernte lokale Klingeln | gesperrt | für SIP / erstmaligen Schlüsselabruf |
| Lokal | experimentelle gelernte Rufsignaturen | gesperrt | nur Schlüsselabruf, falls nötig |

Für eine bestehende funktionierende Cloud-Installation ist Hybrid mit Cloud-Türöffner der empfohlene Modus, wenn auch lokale Ruferkennung gewünscht ist. Die Cloud-Türöffnung benötigt die Cloud-Verbindung, nicht den lokalen Monitor. **Kein automatischer Fallback**, da ein verlorener ACK nicht bedeutet, dass die Tür geschlossen blieb.

## Lokalen Modus einrichten

1. In der FRITZ!Box (oder anderem Router) der Sprechanlage eine feste DHCP-Zuordnung geben. Die private IPv4-Adresse in `localHost` eintragen. Der Adapter sucht nicht das gesamte Netzwerk ab. TCP 20000 muss vom ioBroker-Host erreichbar sein; niemals ins Internet weiterleiten.
2. Hybrid oder Lokal auswählen. Mit Door Entry E-Mail/Passwort wird der OpenWebNet-Gateway-Schlüssel (PswOpen) der eindeutig ausgewählten Anlage automatisch abgerufen und privat in `private/openwebnet.json` gespeichert. Alternativ einen bereits autorisierten, bekannten Schlüssel in `localPassword` eingeben; keine Schlüssel erraten. Bei mehreren Anlagen die Plant-/Gateway-ID angeben. Der Abruf des Schlüssels legt kein zusätzliches SIP-Gerät an. Hybrid benötigt weiterhin die bestehende SIP-Registrierung.
3. **Passiven Lernmodus erlauben** aktivieren und speichern. `info.localConnection = true` bestätigt den SHA-256-authentifizierten Monitoring-Kanal. `door.enabled = false` kontrollieren.
4. Zum passiven Ermitteln der Adresse für den Cloud-Türöffner einmal `local.learnDoor` (Taster, true/ack=false) betätigen. Während `baseline` fünf Sekunden nichts betätigen. Bei `ready_sample1` einmal `local.capture` betätigen. Innerhalb des 30-Sekunden-Fensters den eigenen Türöffner an der Innenstation genau einmal wie gewohnt betätigen (nur wenn vor Ort sicher). Die Aufnahme endet automatisch.
5. Bei `ready_sample2` denselben Ablauf wiederholen. In beiden Proben muss genau ein zueinander passendes Aktivierungs-/Freigabepaar mit gleicher Adresse und gleichem Typ erscheinen. Unmittelbare identische Wiederholungen derselben Phase werden ignoriert, ein weiterer Aktivierungszyklus oder eine andere Adresse nicht. Andernfalls wird der Kandidat verworfen. Bei `confirm_candidate` `local.candidateAddress` und `local.candidateType` prüfen und `local.confirm` betätigen. Die bestätigte Zuordnung wird in `private/local-profile.json` gespeichert, gebunden an IP, Konto-/Geräteauswahl und Schlüssel. Es werden keine Kandidaten durch aktives Öffnen ausprobiert.
6. Optional Haustürklingel (`local.learnFront`) und Wohnungstürklingel (`local.learnApartment`) separat genauso mit zwei Testklingelvorgängen anlernen. Dabei keine weitere Klingel oder Tür betätigen. Der Adapter zieht die Hintergrundmeldungen ab und akzeptiert nur übereinstimmende, unterschiedliche (keine identischen Signaturen oder Teilmengen) Rufsignaturen. Wegen variierender Busmeldungen kann die Zuordnung scheitern oder fehlerhaft sein. In diesem Fall nicht als sicherheitsrelevanten Auslöser verwenden; Hybrid beibehaltend testen. Die lokale Wohnungsklingel ist nicht für jede Verdrahtung verfügbar. Ab 0.2.3 akzeptiert der passive Filter auch die bei zwei echten Etagenrufproben beobachteten erweiterten WHO-7/WHO-8-Ereignisformate. Generische Statusantworten werden bewusst ignoriert. Vor der Nutzung sowohl Etagenruf als auch Haustürruf separat testen; eine verlässliche Unterscheidung ist noch experimentell.
7. Lernmodus ausschalten. Falls Cloud-Öffnung gewünscht: Modus **Hybrid (Cloud-Türöffner, Cloud- und lokale Klingel)** wählen, die zuvor bestätigte und für SIP geprüfte Adresse samt Typ in den Cloud-Einstellungen eintragen und die Cloud-Freigabe bewusst aktivieren. Prüfen, ob `door.enabled = true`. Dann vor Ort mit Sichtkontakt einmal bewusst `door.open` testen. Das bisherige CCU-/ioBroker-Skript und der Datenpunkt bleiben unverändert. Es wird kein lokaler Türöffnerbefehl gesendet.

Eine Lernprobe endet nach 30 Sekunden, Warte- und Bestätigungsphasen nach 120 Sekunden; `local.cancel` oder ein Verbindungsabbruch verwerfen unbestätigte Daten. Bei einer fehlenden oder unvollständigen zweiten Probe bleibt die erste bis zu drei Wiederholungen erhalten; `ready_sample2` signalisiert, dass erneut `local.capture` betätigt werden kann. `local.sampleDiagnostic` zeigt den Grund, `local.sampleFrames` die Zahl passender Meldungen, `local.sampleMatches` die Zahl gültiger Proben. Widersprüchliche Adressen/Typen und mehrere Aktivierungszyklen werden weiterhin abgelehnt. Bei `no_unique_match` oder `samples_differ` neu starten; bereits bestätigte Profile werden erst durch erneute erfolgreiche Bestätigung überschrieben. Während des gesamten Lernmodus ist jede ioBroker-Türöffnung gesperrt.

### Zusätzliche Rufsignaturen (z. B. Lautlos-Modus)

Ab 0.2.4 kann eine Klingel bis zu vier unabhängig bestätigte Rufsignaturen besitzen. Bereits gelernte Signaturen werden beim Upgrade unverändert gelesen. Eine abweichende Signatur wird **zusätzlich** gespeichert; die normale Klingel bleibt dabei erhalten:

1. Den gewünschten Betriebszustand (z. B. Lautlos) am Gerät einstellen. Passiven Lernmodus aktivieren und `info.localConnection = true` kontrollieren.
2. Für die Wohnungstürklingel `local.addApartmentVariant`, für die Haustürklingel `local.addFrontVariant` betätigen. Bei `ready_sample1` bzw. `ready_sample2` `local.capture` betätigen und jeweils genau einmal die betreffende Klingel betätigen; keine weiteren Geräte bedienen. Je Probe werden 30 Sekunden aufgezeichnet.
3. Nur bei `confirm_candidate` bestätigen. `local.apartmentSignatureCount` bzw. `local.frontSignatureCount` zeigt die Anzahl erhaltener Varianten; identische Signaturen werden nicht doppelt gespeichert. Bei `no_unique_match` oder `samples_differ` bleibt das vorhandene Profil erhalten. Die ursprünglichen Taster `local.learnApartment` / `local.learnFront` ersetzen dagegen alle bisherigen Signaturen des jeweiligen Klingeltyps nach Bestätigung.
4. Lernmodus ausschalten und den vorherigen Betriebsmodus/Freigaben wiederherstellen. Beide Rufzustände und die jeweils andere Klingel separat testen. Die bestehenden Ereignis-Datenpunkte bleiben unverändert.

Die alternative Signatur wird nur aus zwei übereinstimmenden passiven Messungen ermittelt; für eine andere Installation oder den Lautlos-Modus wird kein bestimmtes Protokollsignal vorausgesetzt. `local.sampleIgnored` zählt während der letzten Rufprobe empfangene WHO-7/8-Meldungen, die der vorhandene Filter nicht als Lernkandidaten erkennt (inklusive Statusmeldungen). Der Zähler veröffentlicht keine Rohtelegramme. Wenn keine geeigneten Meldungen im Lautlos-Modus ankommen, ist diese Variante mit dem bisherigen Filter nicht anlernbar. Dann ist eine getrennte passive Analyse erforderlich; kein pauschales Melden aller Busereignisse.

Vor dem Upgrade das private Profil sichern. Sobald zusätzliche Varianten bestätigt wurden, muss für einen Downgrade auf 0.2.3 das frühere Profil wiederhergestellt werden, da die ältere Version das erweiterte Format nicht kennt. Keine privaten Profile auf GitHub veröffentlichen.

### Lokale Datenpunkte (unter bticino-c300x.0)

| Datenpunkt | Bedeutung |
|---|---|
| `info.localConnection` / `info.cloudConnection` | Getrennte Verbindungsmeldungen; `info.connection` im Hybridbetrieb mindestens eine Verbindung verfügbar |
| `settings.studioMode` / `settings.silentMode` | Nur lesbar: zuletzt empfangener Status (`on`, `off`, `unknown`) |
| `local.learnDoor`, `local.learnFront`, `local.learnApartment` | Lernziel auswählen |
| `local.addFrontVariant` / `local.addApartmentVariant` | Zusätzliche Rufsignatur anlernen, ohne bisherige zu ersetzen |
| `local.frontSignatureCount` / `local.apartmentSignatureCount` | Anzahl gespeicherter Signaturen je Klingeltyp (0–4) |
| `local.sampleIgnored` | Nicht klassifizierte WHO-7/8-Meldungen der letzten Rufprobe (nur Anzahl) |
| `local.capture` / `local.confirm` / `local.cancel` | Probe aufnehmen / bestätigen / abbrechen |
| `local.learnStatus` / `local.learnKind` | Lernfortschritt / Lernziel |
| `local.candidateAddress` / `local.candidateType` | Unbestätigter Adresskandidat und Typ |
| `local.candidateCount` | Anzahl erlernter Rufmerkmale (vor Bestätigung) |
| `local.learnedAddress` / `local.learnedType` | Bestätigtes Profil |
| `local.frontLearned` / `local.apartmentLearned` | Rufsignatur gespeichert |
| `ring.frontDoor` / `ring.apartmentDoor` | Lokale Rufimpulse (3 s); Front auch aus SIP |
| `ring.lastFrontDoor` / `ring.lastApartmentDoor` | Letzter erkennbarer Ruf (Unix ms) |
| `door.open` / `door.result` | Unverändert: Taster und Ergebnis |

**Studio und Lautlos (ab 0.2.5):** Auf Firmware 1.7.19 wurden die Statusmeldungen beim manuellen Umschalten beobachtet. Beide Datenpunkte sind rein lesend. Nach Adapterstart und erkanntem Verlust der lokalen Verbindung ist der Wert `unknown`, bis die nächste passende Statusmeldung empfangen wird; es erfolgt keine aktive Statusabfrage. Das Umschalten über ioBroker ist nicht unterstützt. Ein Test mit der Studio-Aus-Statusmeldung als Befehl änderte den Gerätezustand nicht. Der Adapter löst keine automatischen Türöffnungen aus.

`accepted` bedeutet, dass Aktivierung und Freigabe per SIP bestätigt wurden, nicht dass ein physischer Türkontakt offen meldet. Bei unklarer Übertragung erfolgt kein weiterer Aktivierungsbefehl. TCP-Keepalive unterstützt die Erkennung von Verbindungsabbrüchen, ist aber keine Garantie für jederzeitige Erreichbarkeit.

Die lokale OpenWebNet-Verbindung authentifiziert beide Seiten mit SHA-256, verschlüsselt jedoch nach der Anmeldung den Busverkehr nicht. Nur im vertrauenswürdigen LAN betreiben. Bei einem geänderten Schlüssel oder einer geänderten IP kann die erneute Bestätigung erforderlich werden. Bei einem rotierten Schlüssel den aktuellen autorisierten Schlüssel manuell hinterlegen oder bei gestopptem Adapter den privaten Schlüsselcache nach Backup entfernen und erneut abrufen. Keine privaten Dateien in ein Git-Repository kopieren.

## Anrufbeantworter (ab 0.2.6, experimentell)

Die Aktivierungs- und Deaktivierungsmeldungen wurden auf Firmware 1.7.19 beobachtet. Ein separater SIP-Test hat den Anrufbeantworter tatsächlich **ausgeschaltet**. Das Einschalten über SIP und der integrierte Adapterablauf sind noch nicht an einer realen Anlage getestet. Die Statusauswertung beruht auf beobachteten lokalen Meldungen, auch bei Betätigung aus der Door Entry App. Keine anlagenspezifischen Parameter sind fest kodiert.

1. In der Instanzkonfiguration die neue Option **Steuerung des Anrufbeantworters ausdrücklich erlauben** aktivieren. Standardmäßig ist sie aus. Nur in Cloud oder Hybrid mit Cloud-Türöffner möglich, auch wenn der Türöffner selbst nicht freigegeben ist. Im passiven Lernmodus, lokalen und alten Nur-Empfang-Hybridmodus bleibt die Steuerung aus.
2. Unter Objekte prüfen, dass `settings.answeringMachineEnabled` wahr ist. Bei anwesender Person und sichtbarem Display zunächst den Aus-Taster testen, danach den experimentellen Ein-Taster. Den realen Gerätezustand kontrollieren.
3. Im Hybridbetrieb publiziert die lokale Überwachung den zuletzt beobachteten Zustand, unabhängig vom SIP-Versandergebnis. Nach Start/Verbindungsverlust bleibt er unbekannt, bis eine passende Statusmeldung eintrifft; es erfolgt keine aktive Abfrage.

| Datenpunkt | Bedeutung |
|---|---|
| `settings.answeringMachine` | Nur lesbarer zuletzt beobachteter Status: `on`, `off`, `unknown` |
| `settings.answeringMachineOn` | Taster: bewusst `true` mit `ack=false` schreiben (experimentell) |
| `settings.answeringMachineOff` | Taster: bewusst `true` mit `ack=false` schreiben |
| `settings.answeringMachineEnabled` | Freigabe und Cloud-Verbindung vorhanden |
| `settings.answeringMachineResult` | `accepted_unconfirmed` = SIP-Server hat angenommen, keine Bestätigung der tatsächlichen Änderung; `uncertain` / abgelehnte / offline / busy-Ergebnisse sind keine Schaltbestätigung |

Keine automatische Wiederholung, keine Warteschlange nach Verbindungsverlust und keine Änderung von Studio oder Lautlos. Die Steuerbefehle werden strikt von der Türöffnung getrennt validiert. Ein gleichzeitig laufender SIP-Steuerbefehl sperrt einen weiteren Steuerbefehl kurzfristig (`busy`); die beiden Türöffnungsphasen können nicht durch einen Anrufbeantworterbefehl unterbrochen werden. Ein Upgrade allein schaltet den Anrufbeantworter nicht.

## Cloud-Konfiguration in ioBroker

1. Unter **Instanzen** die Einstellungen von `bticino-c300x.0` öffnen.
2. E-Mail/Passwort der bestehenden Door Entry App eintragen. Das Passwort nicht an andere weitergeben und nicht in GitHub hinterlegen. Beide Felder sind in `encryptedNative` und `protectedNative` markiert. Berechtigte Admin-Nutzer können die Instanz weiterhin bearbeiten.
3. Die Option zur Anlage eines zusätzlichen SIP-Geräts ausdrücklich erlauben. Das erste Starten registriert einen neuen dedizierten Geräte-Eintrag, `ioBroker-C300X-0`, oder verwendet denselben bereits bestehenden Eintrag wieder. Es wird kein bestehendes Smartphone-Gerät gelöscht. Im privaten Instanzverzeichnis `private/sip.json` werden SIP-Zugang und Zertifikat gespeichert (Datei 600, Ordner 700). Wenn mehrere Anlagen/Gateways existieren, IDs ausdrücklich konfigurieren; keine automatische Auswahl eines nicht eindeutigen Geräts. Geänderte Konto-/Gateway-Daten werden nicht mit einem fremden gespeicherten SIP-Gerät vermischt.
4. Python-Pfad prüfen (normalerweise `/usr/bin/python3`). `Türöffner freigeben` bleibt zunächst aus; Adress- und Typ-Felder leer lassen.
5. Speichern und Adapter aktivieren. Unter Objekte `bticino-c300x.0.info.connection` prüfen. Bei `true` ist SIP registriert. Die Option für das Anlegen des Zusatzgeräts kann nach erfolgreicher erster Registrierung wieder deaktiviert werden.
6. An der echten Tür klingeln lassen. Den neuen Klingel-Datenpunkt überprüfen und sicherstellen, dass auch das Smartphone unverändert klingelt und die ursprüngliche Türöffnung funktioniert.

## Datenpunkte

| Datenpunkt | Typ | Bedeutung |
|---|---|---|
| `bticino-c300x.0.info.connection` | Boolean | SIP verbunden + registriert |
| `bticino-c300x.0.info.status` | String | Status, z. B. connected, offline, initializing |
| `bticino-c300x.0.info.diagnostic` | String | TLS/Netzwerk-Diagnose ohne Geheimnisse |
| `bticino-c300x.0.info.certificateExpires` | String | Ablaufdatum SIP-Zertifikat |
| `bticino-c300x.0.ring.active` | Boolean | Klingelt momentan |
| `bticino-c300x.0.ring.last` | Zahl | Letztes Klingeln (Unix ms) |
| `bticino-c300x.0.ring.event` | JSON-String | Einzelereignis mit ID und Zeit |
| `bticino-c300x.0.door.enabled` | Boolean | Türöffner in der Instanz freigegeben |
| `bticino-c300x.0.door.open` | Button | Bewusst `true` mit `ack=false` schreiben |
| `bticino-c300x.0.door.result` | String | Versand-/SIP-Ergebnis, **kein** physischer Türkontakt |

## Passiver Cloud-Lernmodus (experimentell)

Ob die BTicino-Cloud Türöffnerbefehle einer App parallel an das zusätzliche SIP-Gerät zustellt, ist nicht dokumentiert und noch **nicht an einer echten Anlage bestätigt**. Dieser Modus kann nur empfangene Nachrichten beobachten; ein negatives Ergebnis beweist nicht, dass die App nicht öffnet.

1. In der Instanzkonfiguration **Passiven Lernmodus erlauben** aktivieren und speichern. Der Adapter sperrt seine eigene Türöffnung vollständig, selbst wenn eine alte Türöffner-Freigabe in der Konfiguration steht. Die normale Door Entry App bleibt unverändert.
2. Unter Objekte prüfen, dass `info.connection = true` und `door.enabled = false` sind.
3. Den Taster `learn.start` einmal mit `true` und `ack=false` auslösen. `learn.active = true` / `learn.status = listening` bestätigen das Lernfenster.
4. Nur wenn eine echte Türöffnung an der eigenen Anlage sicher und gewünscht ist, die Tür einmal wie gewohnt in der Door Entry App betätigen. Der Adapter löst dabei keinen Türöffnerbefehl aus.
5. Die Beobachtung endet automatisch nach 120 Sekunden oder mit `learn.stop` (bei Verbindungsabbruch ebenfalls beendet). `learn.received` zählt empfangene SIP-MESSAGE/INFO/NOTIFY im Fenster, `learn.candidates` enthält nur exakt erkannte, vollständige OpenWebNet-Adressen und Typen sowie die Beobachtung von Öffnungs-/Freigabephase. Es werden keine vollständigen SIP-Nachrichten, Roh-Header, Token oder SIP-Kontodaten ausgegeben.

| Datenpunkt | Bedeutung |
|---|---|
| `learn.start` / `learn.stop` | Lernfenster starten/beenden (Taster) |
| `learn.active` | Beobachtung aktiv |
| `learn.status` | disabled, ready, listening, candidate_received, conflicting_candidates, timeout_no_match, offline, stopped, limit_reached |
| `learn.address` / `learn.type` | Unbestätigter Kandidat; leer bei mehreren unterschiedlichen Kandidaten |
| `learn.candidates` | Array eindeutiger Kandidaten mit gesehenen Phasen; keine automatische Übernahme |
| `learn.received` | Anzahl empfangener MESSAGE/INFO/NOTIFY im aktuellen Fenster (nicht die Zahl der Türöffnungen) |
| `learn.last` | Zeitpunkt der letzten passenden Meldung (Unix ms) |

Bei `timeout_no_match` und `learn.received = 0` wurde im Fenster keine entsprechende SIP-Anfrage empfangen. Auch ein einzelner Kandidat ist keine verifizierte Türzuordnung und kein physischer Türkontakt. Die echte Adresse und der Typ müssen weiterhin überprüft werden; nie anhand eines vermuteten Befehls fremde Türen testen. Lernmodus bewusst wieder deaktivieren; `unlockEnabled` ausgeschaltet lassen, bis die Klingel- und Anlagenzuordnung geprüft sind.

## Cloud-Türöffner aktivieren

Erst wenn der Klingeltest erfolgreich abgeschlossen ist, die tatsächliche OpenWebNet-WHERE-Adresse und den Befehlstyp der eigenen Haustür eindeutig feststellen. Der Upstream nennt für manche Installationen 20 und Typ A; das ist **kein** Standard für jede Anlage. Nicht blind testen, da eine falsche Adresse eine andere Tür öffnen könnte. Adresse/Typ in den Instanzeinstellungen bestätigen und erst dann freigeben. Im VIS-Taster den Punkt `door.open` auswählen. Erst vor Ort mit Sichtkontakt einen bewussten Test ausführen, anschließend `door.result` prüfen. `accepted` bedeutet, dass SIP die Befehle bestätigt hat, nicht dass ein physischer Türkontakt eine Öffnung meldet. Bei `uncertain` oder `release_uncertain` die Tür vor Ort kontrollieren. Kein automatischer Wiederholversuch nach fehlender Antwort. Keine automatische Türöffnung beim Klingeln einrichten. Schreibrechte auf `door.open` ausschließlich berechtigten Nutzern geben.

## Diagnose / Sicherheit

Die Installation setzt keine Firmware zurück, ändert keine Geräteeinstellungen und benötigt keine Router-Portfreigabe. Cloud-Zugangsprotokoll ist inoffiziell, kann sich ändern. Die TLS-Serveridentität **und** die provisionierte CA-Kette müssen gültig sein. Upstream nutzt zwar CA-Prüfung, aber keine Hostnamenprüfung. Unsere strengere Prüfung kann zu Inkompatibilität führen; niemals die Prüfung deaktivieren. Bei einer TLS-Störung `info.diagnostic` prüfen und den Adapter stoppen, statt auf eine unsichere Einstellung auszuweichen.

Wenn die App oder das Gerät nach Einrichtung beeinträchtigt ist, Adapter deaktivieren. Nur den eindeutig zusätzlichen Eintrag `ioBroker-C300X-0` aus dem Konto entfernen, falls möglich. Keinen vorhandenen Smartphone-Eintrag löschen. Für Deinstallation Adapterinstanz stoppen und entfernen. Private SIP-Datei in der Instanzdatenablage verbleibt gegebenenfalls; nur nach bestätigter Deinstallation des Zusatzgeräts lokal löschen. Keine Geheimnisse, Zertifikate, IPs oder persönlichen IDs in GitHub-Issues/Logs veröffentlichen.

## Teststatus

**Version 0.2.6:** 100 automatisierte Offline-Tests (30 Node.js und 70 Python). Der Studio-/Lautlos-Status und die verschiedenen Etagenrufsignaturen wurden in der Vorgängerversion an einer Installation bestätigt. Anrufbeantworter-Aus funktionierte in einem separaten SIP-Test; Ein und die Integration in 0.2.6 benötigen noch einen Vor-Ort-Test. Die getrennten Lautlos-/Normal-Rufsignaturen aus 0.2.4 wurden an einer Installation praktisch bestätigt. Die Cloud-Funktionen und die experimentelle lokale Ruferkennung wurden praktisch erprobt. Die vollständige Unterscheidung verschiedener Klingeln bei anderen Verdrahtungen und Firmwareständen ist nicht verifiziert. Der lokale Türöffner wurde wegen Inkompatibilität entfernt. Der passive Cloud-Lernmodus kann weiterhin ohne Kandidaten bleiben. Der Adapter bleibt **Alpha**; eine erfolgreiche Einzelinstallation ist keine allgemeine Kompatibilitäts- oder Sicherheitsgarantie.

### Beispiel: Etagenklingel an eine CCU melden

Optional kann der ioBroker-JavaScript-Adapter ein vorhandenes CCU-Textobjekt über hm-rega beschreiben. Die Objekt-ID der eigenen CCU-Systemvariable einsetzen (der folgende Platzhalter ist absichtlich nicht verwendbar). Die Meldung wird nur bei einem frischen, bestätigten Etagenruf ausgelöst; keine Türöffnung erfolgt.

```js
const RING = 'bticino-c300x.0.ring.lastApartmentDoor';
const PUSH = 'hm-rega.0.DEINE_SYSTEMVARIABLEN_ID';
on({ id: RING, change: 'ne', ack: true }, obj => {
    const stamp = Number(obj.state.val);
    const age = Date.now() - stamp;
    if (!Number.isFinite(stamp) || stamp <= 0 || age > 10000 || age < -1000) return;
    setState(PUSH, 'Klingel Wohnungstüre', false);
});
```

Für Pocket Control muss die CCU-Systemvariable für Push-Nachrichten bereits eingerichtet sein. Das Beispiel ist optional; der Adapter selbst benötigt weder JavaScript-Skripte noch eine CCU.

## Run offline tests / Quellcode

```bash
python3 -m pip install -r python/requirements.txt
npm test
PYTHONPATH=python python3 -m unittest discover -s tests -p 'test_*.py' -v
npm pack
```

Die Datei `.github/workflows/test.yml` führt diese Offline-Prüfungen bei Push/Pull Request aus. Repository: [ioBroker.bticino-c300x](https://github.com/Blau-Mann/ioBroker.bticino-c300x). Die Version 0.2.6 ist als Alpha/Testversion vorgesehen; eine Aufnahme in das offizielle ioBroker-Repository wäre ein anschließender gesonderter Schritt mit den dafür erforderlichen Prüfungen. Keine Zugangsdaten oder Betriebsdateien ins Repository einchecken. Die Ursprungs-Lizenz/Attribution in `LICENSE` und `UPSTREAM.md` beibehalten.

### English summary

Unofficial native ioBroker adapter for the legacy BTicino Classe 300X Door Entry cloud. It exposes doorbell events, a disabled-by-default unlock button, passive mode status and optional answering machine controls. No firmware modifications, MQTT, or Home Assistant required; Python SIP helper uses an anonymous local subprocess pipe. Alpha: 100 offline tests passed. Answering machine OFF was verified in a separate SIP test; ON and the integrated feature need real-device testing. SIP acceptance is not confirmation of the setting. Additional floor-bell signatures and passive Studio/silent status were verified on one installation. Compatibility with other installations is not verified. Local monitoring is passive and local unlocking is not supported. See prerequisites and setup above. Retain the MIT upstream license and attribution.
