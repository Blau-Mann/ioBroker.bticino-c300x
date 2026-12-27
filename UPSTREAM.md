# Herkunft des Protokollcodes

Die Dateien `bridge/vendor/bticino_api.py`, `const.py`, `sip_client.py` stammen aus dem MIT-lizenzierten Projekt https://github.com/Claripinto/ha_bticino_hometouch (Branch main, beim Abruf Commit 2bfd9eca500199c3c5b2ca39df2eaf64df105278, Manifest 4.5.4). Copyright (c) 2026 Marco Monaco, siehe LICENSE. Die HA-Integration selbst ist nicht Bestandteil der Bridge.

Änderungen in den übernommenen Dateien: begrenzte HTTP-Timeouts, keine HTTP-Weiterleitungen, Fehler beim Abruf der SIP-Geräte werden nicht als leere Liste behandelt, und SIP-TLS verlangt eine gültige Server-Identität sowie die beim offiziellen HTTPS-Endpunkt erhaltene CA-Kette. Keine Deaktivierung der Zertifikatsprüfung. Das kann gegenüber dem Upstream zu einem Kompatibilitätsproblem führen, wenn der Server kein passendes Zertifikat anbietet.

Neue Bridge: separates MQTT-Interface, selektive Gerätezuordnung, lokale Zertifikatsspeicherung, manuelle Erneuerung, signierte Befehle, keine automatische Wiederholung eines Türöffnerbefehls nach Zeitüberschreitung und ein eigener Reconnect-Supervisor. Die Lizenz der übernommenen Module bleibt erhalten.

Native Adapterfassung: Der MQTT-Transport ist durch eine lokale anonyme Prozess-Pipe ersetzt. Die einmalige Initialisierung und signierten internen Befehle laufen nur über stdin/stdout; der Adapter öffnet keinen lokalen Serverport. Die Cloud-Passwörter werden in ioBroker als geschützte und verschlüsselte native Einstellungen gespeichert; SIP-Zertifikate/Schlüssel liegen separat im privaten Instanzverzeichnis. Eine Rückwärtskompatibilität für ältere cryptography-Versionen bei der Zertifikatsablaufzeit wurde ergänzt.
