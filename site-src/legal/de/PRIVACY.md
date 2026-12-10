# Datenschutzerklärung von PhishLens

Zuletzt aktualisiert: 10. Dezember 2026.

PhishLens ist eine Chrome-Erweiterung, die E-Mails auf Phishing prüft.
Diese Seite erklärt, welche Daten sie verarbeitet, wohin diese gehen und
was gespeichert wird. Sie gilt für die Erweiterung und den gehosteten
Server PhishLens Cloud unter `phishlens.dev`.

## Kurz gesagt

- PhishLens liest eine E-Mail nur, wenn Sie darum bitten (die
  Schaltflächen **Prüfen**), oder automatisch, wenn Sie in den
  Einstellungen **Neue E-Mails automatisch prüfen** einschalten
  (standardmäßig aus).
- Die E-Mail wird an den in den Einstellungen gewählten Server gesendet:
  Ihren eigenen Computer (lokal mit Docker oder Python), Ihren eigenen
  Server oder PhishLens Cloud. Die Erweiterung sendet nichts anderswohin, außer den Meldungen, die Sie senden möchten (siehe unten).
- Der Server prüft die E-Mail und gibt ein Urteil zurück. Er speichert
  weder E-Mail-Inhalte noch Absender oder Betreffzeilen.
- Ihr Prüfverlauf bleibt in Ihrem Browser. Er wird nie hochgeladen.
- Es gibt keine Konten, keine Analyse-Tools, keine Werbung und keinen
  Verkauf von Daten.
- Sie können ein falsches Urteil melden oder die Statistik Ihrer
  Bewertungen teilen. Gesendet wird nur, was Sie sehen und bestätigen:
  der Text der E-Mail ohne Namen, Adressen, Nummern und Link-Pfade, oder
  eine Statistik ohne jeden E-Mail-Inhalt.

## Was die Erweiterung liest

Bei einer Prüfung liest die Erweiterung aus der geöffneten Gmail- oder
Outlook-Seite:

- den Text der Nachricht, ihren Betreff sowie Namen und Adresse des Absenders;
- die Ziele der Links in der Nachricht;
- in Gmail die Endung des Namens jedes Anhangs (`pdf`, oder `pdf.exe`,
  wenn auf eine Dokumentendung eine weitere folgt, mit einer Markierung,
  wenn der Name Zeichen enthält, die die Leserichtung umkehren), nie den
  Namen selbst und nicht die Datei;
- die Authentifizierungshinweise, die Gmail anzeigt (gesendet von,
  signiert von);
- bei eingeschaltetem **Vollständige Header lesen** (Standard) die
  Originalnachricht, wie sie die Gmail-Seite „Original anzeigen“
  liefert: alle Header und die Textteile, ohne die angehängten Dateien;
- bei der Prüfung eines Anhangs die angehängte Datei.

Das Fenster der Erweiterung liest außerdem Dateien, die Sie dort
ablegen, und Text, den Sie einfügen.

## Wohin die Daten gehen

Alle Prüfanfragen gehen an einen einzigen Server, den Sie in den
Einstellungen der Erweiterung wählen:

| Auswahl | Wohin Ihre E-Mail geht |
| --- | --- |
| Lokaler Server | Ihr eigener Computer (`127.0.0.1:8000`). Nichts verlässt ihn, außer den unten genannten Abfragen von Bedrohungsdaten. |
| Eigene URL | Der Server, den Sie eingegeben haben. Es gilt die Richtlinie seines Betreibers. |
| PhishLens Cloud | Der gehostete Server des PhishLens-Autors bei Google Cloud in Belgien, erreichbar über Cloudflare. Nichts wird gespeichert (siehe unten). |

Der Server prüft die in einer E-Mail gefundenen Links bei Diensten für
Bedrohungsdaten. Dazu sendet er **nur die Linkadressen** (nie den
E-Mail-Text, den Absender oder den Betreff):

- Google Safe Browsing (vollständige URLs, wenn ein API-Schlüssel
  eingerichtet ist);
- URLhaus von abuse.ch (vollständige URLs);
- Spamhaus DBL (Domainnamen, über DNS);
- PhishTank (Abgleich mit einer auf den Server heruntergeladenen Liste;
  keine Anfrage pro E-Mail).

## Meldungen, die Sie senden möchten

Unter jedem Urteil zeigt PhishLens die erkannte Sprache und einen Link
**Falsches Urteil? Melden**; die Ansicht Statistiken bietet denselben
Link für Prüfungen, die Sie als **Falsch** markiert haben, und eine
Schaltfläche **Meine Statistik teilen**. Nichts wird gesendet, bevor Sie
auf **Senden** klicken, nachdem Sie gelesen haben, was gesendet wird.

| Meldung | Was gesendet wird | Was nie gesendet wird |
| --- | --- | --- |
| Falsches Urteil | Betreff, Text und Link-Domains dieser E-Mail nach der Anonymisierung (Namen nach einer Anrede oder einem Titel, Ihr eigener Name und Ihre Adresse, wie sie auf der Mail-Seite stehen, E-Mail-Adressen, Telefonnummern, lange Nummern wie Konten, Karten und Codes, IBAN, @Handles und Benutzernamen, Pfad und Parameter jedes Links), der Text so, wie Sie ihn bearbeitet haben, das Urteil, die Werte, der Bewertungsweg, die erkannte Sprache und Ihre Antwort, die Version der Erweiterung und die Sprache der Oberfläche | Die Adresse des Absenders, die Original-E-Mail, ihre Header und Anhänge |
| Statistik | Für jede Prüfung in Ihrem Verlauf: der Tag, wo geprüft wurde (Gmail, Outlook, Fenster der Erweiterung), das Urteil, die Werte, ob der Absender vertrauenswürdig war, Ihre Bewertung Richtig / Falsch, die erkannte Sprache und Ihre Antwort | Betreffzeilen, Absender, Texte, Links |

Meldungen gehen an PhishLens Cloud, egal welchen Server Sie für die
Prüfungen nutzen. Der Server anonymisiert den Text ein zweites Mal mit
denselben Regeln, speichert die Meldung ohne Ihre IP-Adresse oder andere
Anfragedaten (die unten beschriebenen Anfrageprotokolle erfassen die
Anfrage dennoch 30 Tage lang) und gibt eine Referenz zurück.
Über jede neue Meldung erhält der Betreiber eine kurze Benachrichtigung
über einen Push-Dienst (ntfy): Art, gemeldetes Urteil, Sprache, wo die
E-Mail geprüft wurde, und Referenz (bei Statistiken die Zahl der
Prüfungen), nie Inhalte der E-Mail.
Meldungen
dienen nur dazu, PhishLens zu messen und zu verbessern (zum Beispiel, um
das Textmodell mit legitimen E-Mails zu trainieren, die es falsch
beurteilt hat); sie werden nie veröffentlicht oder weitergegeben. Sie
werden höchstens zwei Jahre aufbewahrt. Um eine Meldung löschen zu
lassen, schreiben Sie an privacy@phishlens.dev mit ihrer Referenz oder
eröffnen Sie ein Issue unter https://github.com/AnzouK/PhishLens/issues
(die Referenz allein verrät nichts über die Meldung).

Damit Sie auch aus der Ansicht Statistiken melden können, bleibt der
anonymisierte Text Ihrer letzten Gmail- und Outlook-Prüfungen 7 Tage
lang in Ihrem Browser (höchstens 50 E-Mails). Er verlässt den Browser
nie, außer Sie melden diese Prüfung.

## Was gespeichert wird und wie lange

| Daten | Wo | Wie lange |
| --- | --- | --- |
| Prüfverlauf (Betreff, Absender, Urteil, Werte, wichtigste Wörter der Erklärung, erkannte Sprache und Ihre Antwort) | Ihr Browser (`chrome.storage.local`) | Bis Sie ihn löschen (Statistiken, **Löschen**), höchstens die letzten 500 Prüfungen |
| Zwischenspeicher der Erklärungen (die Wörter, die ein Urteil erklären, über einen Hash des Textes zugeordnet) | Ihr Browser | 30 Tage, höchstens 200 Einträge; mit dem Verlauf gelöscht |
| Anonymisierter Text der letzten Gmail- und Outlook-Prüfungen, für Meldungen | Ihr Browser | 7 Tage, höchstens 50 E-Mails; wird mit dem Verlauf gelöscht |
| Von Ihnen gesendete Meldungen (anonymisierter Text oder Statistik, siehe oben) | PhishLens Cloud (Google Cloud Storage, USA; eine Datei pro Meldung) | Höchstens zwei Jahre; auf Anfrage mit der Referenz gelöscht |
| Ergebnisse der automatischen Prüfung (Unterhaltungs-ID, Urteil, Wert, ein kurzer Abdruck der Zeile im Posteingang) | Ihr Browser | Die letzten 500 E-Mails; mit dem Verlauf gelöscht |
| Einstellungen | Ihr Browser | Bis zur Änderung |
| Link-Urteile (URL, Urteil, Quelle) | Server-Cache (SQLite) | 24 Stunden |
| Zurückgesendete Ergebnisse (Urteil, Werte, Link-Urteile, Wörter der Erklärung), über einen Hash der E-Mail zugeordnet; nicht die E-Mail selbst | Arbeitsspeicher des Servers | 24 Stunden oder bis zum Neustart des Servers |
| Text, Header und Anhänge von E-Mails | Arbeitsspeicher des Servers, während der Anfrage | Nicht gespeichert |
| Metadaten der Anfragen (Zeit, Pfad, Status, IP-Adresse, Browser) | Anwendungs- und Anfrageprotokolle von PhishLens Cloud (Google Cloud) | 30 Tage; der Inhalt von Anfragen wird nie protokolliert |

PhishLens Cloud zählt außerdem Urteile pro Bewertungsweg für die
Überwachung (Prometheus-Zähler). Das sind nur Zahlen, ohne E-Mail-Daten.

## Diese Website

`phishlens.dev` setzt keine Cookies und verwendet keine
Tracking-Skripte, daher gibt es nichts zuzustimmen. Die Website wird von
Cloudflare Pages ausgeliefert: Cloudflare verarbeitet jede Anfrage
(Seite, Zeit, verweisende Seite, Browsertyp, IP-Adresse), um sie
auszuliefern, und PhishLens sieht nur die zusammengefassten
Besucherzahlen von Cloudflare, die nie weitergegeben werden. Die Seite
fragt die öffentliche API von GitHub nach der neuesten Versionsnummer,
was GitHub als normale Anfrage Ihres Browsers sieht.

Wenn Sie die Leiste schließen, die Ihre Sprache vorschlägt, oder eine
Sprache wählen, merkt sich die Website das im lokalen Speicher Ihres
Browsers (eine einzige Einstellung, die nie übertragen wird).

## Berechtigungen

| Berechtigung | Wozu |
| --- | --- |
| `storage` | Ihre Einstellungen, Ihren Prüfverlauf und die Zwischenspeicher im Browser aufbewahren. |
| `notifications` | Sie warnen, wenn die automatische Prüfung eine Phishing-E-Mail findet. |
| `scripting` | Nach einem Update die neue Version der Prüf-Schaltflächen in bereits geöffnete Gmail- und Outlook-Tabs einsetzen, damit Sie diese nicht neu laden müssen. |
| Zugriff auf `mail.google.com` | Die Prüf-Schaltflächen und Hinweise in Gmail anzeigen und die geprüfte E-Mail lesen. |
| Zugriff auf Outlook im Web (`outlook.office.com`, `outlook.office365.com`, `outlook.live.com`) | Dasselbe in Outlook (nur manuelle Prüfungen). |
| Zugriff auf `phishlens.dev` | Prüfungen an PhishLens Cloud senden, den Standardserver. |
| Optional: `127.0.0.1`, `localhost` oder die Adresse Ihres eigenen Servers | Nur angefragt, wenn Sie in den Einstellungen einen lokalen oder eigenen Server wählen, und nur für diesen Host, auf jedem Port. |

## Ihre Möglichkeiten

- Schalten Sie **Vollständige Header lesen** oder **Neue E-Mails
  automatisch prüfen** jederzeit in den Einstellungen aus.
- Verwenden Sie den lokalen Server, damit E-Mails Ihren Computer nie
  verlassen.
- Löschen Sie den Verlauf in der Ansicht Statistiken, oder entfernen Sie
  die Erweiterung, um alles zu löschen, was sie gespeichert hat.
- Wenn Sie nie eine Meldung senden, verlässt nichts Ihren Browser außer
  den Prüfungen selbst, an den von Ihnen gewählten Server.

## Kinder

PhishLens richtet sich nicht an Kinder und erhebt nicht wissentlich
Daten über sie.

## Wer verantwortlich ist

PhishLens ist ein persönliches, nicht kommerzielles Projekt, betrieben
von einer Privatperson, die für PhishLens Cloud und diese Website
verantwortlich ist. Zwei Dienstleister verarbeiten den Datenverkehr:

- **Cloudflare** (Cloudflare, Inc., San Francisco, Kalifornien, USA)
  liefert diese Website aus, betreibt das DNS der Domain und leitet die
  an `phishlens.dev` gerichteten Anfragen für PhishLens Cloud an den
  Analyseserver weiter. Eine Anfrage läuft über das
  Cloudflare-Rechenzentrum, das Ihnen am nächsten liegt.
- **Google Cloud** (Google LLC, Mountain View, Kalifornien, USA) führt
  die Analyse auf Cloud Run aus, in der Region europe-west1 in Belgien;
  dort werden E-Mails im Arbeitsspeicher analysiert und nicht
  gespeichert. Die Meldungen, die Sie senden, werden in einem privaten
  Google-Cloud-Storage-Bucket in den USA aufbewahrt (Region
  us-central1).

Kontakt: privacy@phishlens.dev.

## Ihre Rechte

Sie können erfragen, was PhishLens Cloud über Sie speichert, und es
löschen lassen: eine Meldung, die Sie gesendet haben (nennen Sie ihre
Referenz), oder die Einträge Ihrer Anfragen in den Protokollen, die 30
Tage aufbewahrt werden (nennen Sie Datum und IP-Adresse). Schreiben Sie
an privacy@phishlens.dev; Sie erhalten innerhalb von 30 Tagen eine
Antwort. PhishLens speichert keine E-Mails, Konten oder Profile, daher
gibt es in der Regel nichts weiter herauszugeben oder zu löschen.

## Änderungen und Kontakt

Änderungen dieser Erklärung sind im [Änderungsprotokoll](CHANGELOG.md)
des Projekts aufgeführt. Fragen und Anliegen zu Ihren Daten:
privacy@phishlens.dev. Fehler und Vorschläge: eröffnen Sie ein Issue
unter https://github.com/AnzouK/PhishLens/issues. Sicherheitsprobleme:
melden Sie sie vertraulich wie in [SECURITY.md](SECURITY.md)
beschrieben.
