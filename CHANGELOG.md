# Changelog

## 0.2.6 (alpha, pending hardware validation)

- Neuer optionaler SIP-Anrufbeantworter mit getrennten Ein-/Aus-Tastern und read-only lokalem Status. Aus separat an Firmware 1.7.19 bestätigt; Ein und die integrierte Funktion sind experimentell.
- Freigabe standardmäßig aus; signierte, getrennt validierte, frische Befehle; keine Überschneidung mit Türbefehlen und keine automatische Wiederholung. SIP-Annahme bleibt ausdrücklich unbestätigt.
- Keine neue Steuerung für Studio/Lautlos, keine Änderung der bisherigen Klingel- und CCU-Datenpunkte; keine Firmware-Modifikation.
- 100 Offline-Tests (30 Node.js, 70 Python).

## 0.2.5 (alpha, pending hardware validation)

- Lesbare Datenpunkte `settings.studioMode` und `settings.silentMode` für die auf Firmware 1.7.19 beobachteten lokalen Statusmeldungen. Unbekannt beim Start und nach erkannter lokaler Trennung.
- Statusmeldungen werden vom Ruflernen und der Rufklassifizierung getrennt. Keine neuen Schaltbefehle oder aktiven Abfragen; Cloud-Türöffner und CCU-Rufmeldungen bleiben unverändert.
- 90 Offline-Tests (27 Node.js, 63 Python).

## 0.2.4 (alpha, pending hardware validation)

- Bis zu vier getrennt bestätigte Signaturen pro Klingeltyp. Neue Taster zum Hinzufügen ohne Ersetzen der bisherigen Zuordnung, z. B. für abweichende Rufsignale bei Lautlos.
- Bestehendes Profil wird beim Upgrade unverändert gelesen; bei späterem Downgrade nach dem Speichern neuer Varianten vorheriges Profil wiederherstellen.
- Signaturanzahl und begrenzte, wertfreie Diagnose für nicht klassifizierte WHO-7/8-Meldungen hinzugefügt.
- Keine Änderung am Türöffner-Transport, an der CCU-Schnittstelle oder am bestehenden Klingelereignis.
- 87 Offline-Tests (25 Node.js, 62 Python). Reale Lautlos-Kompatibilität noch zu prüfen.

## 0.2.3 (alpha)

- Passiver Etagenruf-Filter um die bei zwei realen Messungen der Classe 300X 1.7.19 nachgewiesenen erweiterten WHO-7/WHO-8-Ereignisformate ergänzt.
- Keine konkreten Anlagenadressen fest hinterlegt; zwei separate Lernproben, exakte Übereinstimmung und Bestätigung bleiben erforderlich. Generische Statusantworten bleiben ausgeschlossen.
- Cloud/SIP-Türöffner und alle Sperren aus 0.2.2 unverändert.
- 77 Offline-Tests (24 Node.js, 53 Python).
- Experimentelles Etagenruf-Lernen im Hybridbetrieb praktisch erprobt; die Unterscheidung in weiteren Anlagen bleibt experimentell.

## 0.2.2 (alpha)

- Türöffner ausschließlich über den bestehenden Cloud-/SIP-Weg; lokaler Befehlsmodus entfernt, da die getestete Anlage den lokalen Öffnungsbefehl ablehnte.
- Neuer Hybridmodus für Cloud-Öffnen plus lokalen passiven Ruferkennung. Bestehende Hybridkonfiguration bleibt bis zur ausdrücklichen Auswahl des neuen Modus nur lesend.
- Cloud-Öffnen unabhängig von lokaler Erreichbarkeit; weiterhin kein automatischer Fallback, kein Öffnen im Lernmodus.
- 72 Offline-Tests (24 Node.js, 48 Python), einschließlich Transportwahl und Sperrprüfung.

## 0.2.1 (alpha)

- 72 Offline-Tests (23 Node.js, 49 Python).

- 30 Sekunden pro lokaler Lernprobe; bis zu drei Wiederholungen unvollständiger zweiter Proben ohne Verlust der ersten.
- Begrenzte identische Bus-Wiederholungen derselben Phase akzeptieren, widersprüchliche Adressen/Typen weiterhin verwerfen.
- Sanitierte Probendiagnose, Anzahl passender Meldungen und Anzahl unabhängiger Treffer; keine Rohdaten.

## 0.2.0 (alpha)

- Optionale Betriebsarten Hybrid und Lokal, SHA-256-authentifiziertes OpenWebNet-Monitoring auf TCP 20000.
- Privater, an die Geräteauswahl gebundener Schlüsselcache; keine zusätzliche SIP-Registrierung im lokalen Modus.
- Passiver Lernablauf mit Hintergrundaufnahme, zwei getrennten Proben, Konfliktprüfung und ausdrücklicher Bestätigung. Keine aktiven Adressproben.
- Lokal bestätigte Türöffnerzuordnung und getrennte, experimentelle Rufsignaturen; separate Freigabe.
- Kein Cloud-Fallback und keine Wiederholung eines möglicherweise ausgeführten Türöffnerbefehls.
- Bestehende Cloud-Konfiguration und Datenpunkte bleiben Standard und kompatibel.
- 64 Offline-Tests (22 Node.js, 42 Python), einschließlich simuliertem TCP-Gateway. Lokaler Befehlsmodus und Rufsignaturen müssen an realer Anlage geprüft werden.

## 0.1.2 (alpha)

- Optional passive, bounded 120-second learning mode for received SIP MESSAGE/INFO/NOTIFY OpenWebNet candidates, with strict parsing, explicit start/stop, and sanitized state output.
- Never enable unlock while learning mode is permitted; never automatically adopt a candidate.
- Allow an already-authorized pending two-part unlock time to send its release before forced shutdown.
- 47 offline tests, including malformed messages, conflicts, blocked unlock and timeout. Real app forwarding still unverified.

## 0.1.1 (alpha)

- Report Python version and missing dependency errors as sanitized structured status codes.
- Preserve the final worker diagnostic and report process exit status.
- Bound controller shutdown; stop and reap the private worker without waiting indefinitely for the states database.

## 0.1.0 (alpha)

- Native ioBroker instance data and Admin JSON configuration.
- Private Python SIP worker, Door Entry cloud provisioning, ring events and explicitly enabled unlock.
- No MQTT, Home Assistant, or user-written scripts.
- Offline test coverage; real-device and controller tests outstanding.
