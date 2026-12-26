namespace IntrusionSentinel.Core.Alerts;

/// <summary>
/// The words of the alerts, in Italian (<c>it</c>, the default) and English (<c>en</c>). The explanations are one plain
/// sentence per level code (<see cref="Analysis.ThreatClassifier.Codes"/>), with none of the attacker's text in them.
/// </summary>
public sealed record AlertTexts(
    string DangerousTitle, string DangerousBody, string Why, string CompromisedTitle, string CompromisedBody, string WhatC2,
    string WhatHost, string IncidentTitle, string IncidentOther, IReadOnlyDictionary<string, string> Incidents,
    string HostTitle, string GuardianStopped, string HostAlertOther, IReadOnlyDictionary<string, string> HostFindings,
    IReadOnlyDictionary<string, string> HostAlerts, string MoreTitle,
    string MoreBody, string TestTitle, string TestBody, string At, string Page, string Unknown, IReadOnlyDictionary<string, string> Explanations)
{
    public static readonly AlertTexts Italian = new(
        "PERICOLO", "Indirizzo pericoloso: {0}", "Perché",
        "SERVER COMPROMESSO", "Il server risulta compromesso: {0}. Indirizzi: {1}.", "chiama un centro di comando di malware", "attività dentro il server dopo un attacco",
        "INCIDENTE", "Nuovo incidente ({0})",
        new Dictionary<string, string>
        {
            ["incident-ssh-login"] = "Qualcuno è entrato via SSH indovinando la password.",
            ["incident-web-exploit"] = "Un attacco web ha eseguito comandi sul server.",
            ["incident-c2"] = "Il server chiama un controllore di malware.",
        },
        "SERVER DA CONTROLLARE", "{0} è installato ma fermo: non vede più nulla.", "Attività critica dentro il server, di origine sconosciuta.",
        new Dictionary<string, string>
        {
            ["audit-uid0-account"] = "C'è un secondo account root.",
            ["audit-empty-password"] = "Un account che può entrare non ha password.",
            ["audit-new-account"] = "È stato aggiunto un account che può entrare.",
            ["audit-new-sudo"] = "Un account può ora diventare root.",
            ["audit-new-ssh-key"] = "È stata aggiunta una chiave SSH.",
            ["audit-ld-preload"] = "Una libreria viene caricata in ogni programma.",
            ["audit-persistence-new"] = "C'è qualcosa di nuovo che si avvia da solo.",
            ["audit-persistence-changed"] = "È cambiato qualcosa che si avvia da solo.",
            ["audit-suspicious-process"] = "Un programma gira da una cartella temporanea o dalla memoria.",
            ["audit-stale"] = "Il controllo del server (audit) si è fermato.",
        },
        new Dictionary<string, string>
        {
            ["CryptoMining"] = "È partito un programma che genera criptovalute, di origine sconosciuta.",
            ["LogTampering"] = "Qualcuno ha cancellato dei log, di origine sconosciuta.",
            ["SensitiveFileAccess"] = "Sono stati letti file riservati, di origine sconosciuta.",
            ["DecoyAccess"] = "È stato letto un file esca: nessun programma legittimo lo usa, qualcuno nel server cerca segreti.",
            ["SuspiciousExecution"] = "È partito un programma sospetto, di origine sconosciuta.",
            ["Persistence"] = "È stato lasciato un modo per rientrare, di origine sconosciuta.",
            ["PrivilegeEscalation"] = "Un tentativo di ottenere più permessi, di origine sconosciuta.",
        },
        "ALTRI AVVISI", "… e altri {0} avvisi nell'ultima ora: apri la pagina di monitoraggio.",
        "PROVA", "Gli avvisi del toolkit arrivano qui. Riceverai un messaggio per ogni indirizzo pericoloso, server compromesso, incidente o segnale critico sul server.",
        "Ora", "Pagina", "luogo sconosciuto",
        new Dictionary<string, string>
        {
            ["c2"] = "il server chiama un centro di comando di malware",
            ["host-activity"] = "dopo essere entrato ha agito dentro il server",
            ["login-after-failures"] = "è entrato dopo molti tentativi di password falliti",
            ["login-unexpected-country"] = "è entrato da un Paese inatteso",
            ["exploit-succeeded"] = "un attacco al sito ha avuto risposta positiva",
            ["prompt-injection-delivered"] = "istruzioni per un'intelligenza artificiale consegnate al sito",
            ["exploit-path-exists"] = "ha attaccato una pagina che esiste",
            ["login-bruteforce-rejected"] = "molti tentativi di password, tutti respinti",
            ["campaign"] = "fa parte di una campagna contro un account",
            ["blacklisted"] = "è in una lista nera",
            ["banned"] = "è stato bannato",
            ["repeated"] = "è tornato più volte per ore",
            ["prompt-injection"] = "ha scritto istruzioni per un'intelligenza artificiale",
            ["ics-commands"] = "ha mandato comandi a un protocollo industriale",
            ["agentic-framework"] = "usa un programma di attacco guidato da un'intelligenza artificiale",
            ["decoy-path"] = "ha cercato una pagina esca",
            ["probe-files-not-found"] = "ha cercato file che non ci sono",
            ["probe-pages"] = "richieste da scanner",
            ["exploit-rejected"] = "attacchi respinti",
            ["waf-alerts"] = "richieste segnalate dal firewall web",
            ["login-rejected"] = "tentativi di accesso respinti",
            ["flood"] = "troppe richieste",
            ["scan-ports"] = "ha bussato a porte chiuse",
            ["ids"] = "segnalato dal controllo della rete (Suricata)",
            ["login-accepted"] = "è entrato dopo aver attaccato",
            ["other"] = "attività sospetta",
        });

    public static readonly AlertTexts English = new(
        "DANGER", "Dangerous address: {0}", "Why",
        "HOST COMPROMISED", "The host looks compromised: {0}. Addresses: {1}.", "it calls a malware control server", "activity inside the host after an attack",
        "INCIDENT", "New incident ({0})",
        new Dictionary<string, string>
        {
            ["incident-ssh-login"] = "Someone got in over SSH after guessing the password.",
            ["incident-web-exploit"] = "A web attack ran commands on the host.",
            ["incident-c2"] = "The host is calling a malware controller.",
        },
        "CHECK THE HOST", "{0} is installed but not running: it sees nothing.", "Critical activity inside the host, of unknown origin.",
        new Dictionary<string, string>
        {
            ["audit-uid0-account"] = "There is a second root account.",
            ["audit-empty-password"] = "An account that can log in has no password.",
            ["audit-new-account"] = "An account that can log in was added.",
            ["audit-new-sudo"] = "An account can now become root.",
            ["audit-new-ssh-key"] = "An SSH key was added.",
            ["audit-ld-preload"] = "A library is loaded into every program.",
            ["audit-persistence-new"] = "Something new starts by itself.",
            ["audit-persistence-changed"] = "Something that starts by itself was changed.",
            ["audit-suspicious-process"] = "A program is running from a temporary folder or from memory.",
            ["audit-stale"] = "The host's audit has stopped.",
        },
        new Dictionary<string, string>
        {
            ["CryptoMining"] = "A crypto miner started, of unknown origin.",
            ["LogTampering"] = "Someone cleared logs, of unknown origin.",
            ["SensitiveFileAccess"] = "Sensitive files were read, of unknown origin.",
            ["DecoyAccess"] = "A decoy file was read: no legitimate program uses it, someone inside the host is looking for secrets.",
            ["SuspiciousExecution"] = "A suspicious program started, of unknown origin.",
            ["Persistence"] = "A way back in was left, of unknown origin.",
            ["PrivilegeEscalation"] = "An attempt to get more rights, of unknown origin.",
        },
        "MORE ALERTS", "… and {0} more alerts in the last hour: open the monitoring page.",
        "TEST", "The toolkit's alerts arrive here. You will get a message for each dangerous address, compromised host, incident or critical sign on the host.",
        "Time", "Page", "unknown place",
        new Dictionary<string, string>
        {
            ["c2"] = "the host calls a malware control server",
            ["host-activity"] = "once in, it acted inside the host",
            ["login-after-failures"] = "logged in after many failed passwords",
            ["login-unexpected-country"] = "logged in from an unexpected country",
            ["exploit-succeeded"] = "an attack on the site was answered with success",
            ["prompt-injection-delivered"] = "instructions for an AI delivered to the site",
            ["exploit-path-exists"] = "attacked a page that exists",
            ["login-bruteforce-rejected"] = "many password tries, all refused",
            ["campaign"] = "part of a campaign against an account",
            ["blacklisted"] = "on a blacklist",
            ["banned"] = "was banned",
            ["repeated"] = "kept coming back for hours",
            ["prompt-injection"] = "wrote instructions for an AI",
            ["ics-commands"] = "sent commands to an industrial protocol",
            ["agentic-framework"] = "uses an attack program driven by an AI",
            ["decoy-path"] = "asked for a decoy page",
            ["probe-files-not-found"] = "looked for files that are not there",
            ["probe-pages"] = "scanner requests",
            ["exploit-rejected"] = "attacks refused",
            ["waf-alerts"] = "requests flagged by the web firewall",
            ["login-rejected"] = "login tries refused",
            ["flood"] = "too many requests",
            ["scan-ports"] = "knocked on closed ports",
            ["ids"] = "flagged by the network IDS (Suricata)",
            ["login-accepted"] = "logged in after attacking",
            ["other"] = "suspicious activity",
        });

    /// <summary>English for <c>en</c> (any case), Italian otherwise.</summary>
    public static AlertTexts For(string? language) =>
        string.Equals(language?.Trim(), "en", StringComparison.OrdinalIgnoreCase) ? English : Italian;
}
