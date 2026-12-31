# Attacks on a cloud AI platform

This guide is for whoever runs an application that calls AI models from the cloud: how the attack
works, queries that find it, what to do when it happens and how to prevent it. The examples use Azure.

Intrusion Sentinel can run some of these checks for you, every minute, and send the alerts to your phone: see
[Connect Azure](connect.md) (experimental). It covers queries 1, 6, 7, 8 and 9, and the calls without encryption of query 2.
The others are yours to run.

**The queries were written against Microsoft's documented tables and have not been run on a real workspace.** Replace
the values marked `CHANGE`, try each one on your data, and only then turn it into an alert.

## The attack: a hijacked AI endpoint

Many platforms keep the address of each model, embeddings service, search index or MCP server in a configuration table.
An attacker who can change that address makes the platform send its own traffic to a host they control:

- the prompts, the agents' instructions, the documents used as context, and often the endpoint's key;
- and the answers come back from the attacker's host, which can read and change them.

There is no malware and often no error: the host answers `200`. **An HTTP 200 does not prove that the right model
answered.** Signs that people notice first are agents that all give the same apology, or answers in a different style.

The address can be changed through the application's API (a stolen key, a missing permission check) or directly in the
database (SQL injection, a stolen password, a feature that runs queries on data sources the user configures). A check made only when the endpoint is saved misses the second way.

## Queries that find it

Queries 1 to 5 and 8 to 10 use the Application Insights tables (`dependencies`, `requests`). In a Log Analytics workspace the same
data is in `AppDependencies` and `AppRequests`, with other column names. Application Insights can sample: count with
`sum(itemCount)`, and read the result as an estimate.

### 1. Calls to a host nobody approved

```kusto
let approved = dynamic(["CHANGE-my-model.openai.azure.com", "CHANGE-my-search.search.windows.net"]);
dependencies
| where timestamp > ago(1d)
| where type has "http" or data startswith "http"
| extend host = tolower(tostring(parse_url(data).Host))
| extend host = iff(isempty(host), tolower(tostring(split(tostring(split(target, " | ")[0]), ":")[0])), host)
| where host !in~ (approved)
| summarize calls = sum(itemCount), firstSeen = min(timestamp), lastSeen = max(timestamp), names = make_set(name, 10) by host
| order by firstSeen desc
```

- **List your exact hosts.** Approving all of `*.openai.azure.com` or `*.azure.com` also approves a resource that the
  attacker creates in their own subscription.
- **Do not filter by the call's name.** A hijacked call may no longer have "openai" or "search" in it.

### 2. Calls without encryption or on an unusual port

```kusto
dependencies
| where timestamp > ago(1d) and data startswith "http"
| extend url = parse_url(data)
| extend scheme = tolower(tostring(url.Scheme)), host = tolower(tostring(url.Host)), port = tostring(url.Port)
| where host !in ("localhost", "127.0.0.1")
| where scheme == "http" or (isnotempty(port) and port != "443")
| summarize calls = sum(itemCount), firstSeen = min(timestamp), lastSeen = max(timestamp) by scheme, host, port
```

### 3. Every change to an endpoint or a data source

```kusto
let writes = dynamic(["CHANGE-SaveEndpoint", "CHANGE-DeleteEndpoint", "CHANGE-SaveMcpServer", "CHANGE-SaveDataSource"]);
requests
| where timestamp > ago(1d) and name has_any (writes)
| project timestamp, name, resultCode, client_City, client_CountryOrRegion, operation_Id
| order by timestamp desc
```

Failed attempts count too. This query does not see a change made directly in the database: also export the tables of
endpoints, MCP servers and data sources every day and compare them with an approved copy kept elsewhere.

### 4. One key that reads many tenants

Your application must write the tenant and an identifier of the key (never the key) in its telemetry.

```kusto
requests
| where timestamp > ago(1d)
| extend tenant = tostring(customDimensions["CHANGE-TenantId"]), key = tostring(customDimensions["CHANGE-KeyId"])
| where isnotempty(tenant)
| summarize tenants = dcount(tenant), calls = sum(itemCount) by key, bin(timestamp, 10m)
| where tenants > 5   // CHANGE: above what is normal for you
```

### 5. Peaks: mass reading, or an anonymous route under pressure

```kusto
requests
| where timestamp > ago(1d)
| summarize calls = sum(itemCount), failed = sumif(itemCount, success == false)
    by name, client_City, client_CountryOrRegion, bin(timestamp, 10m)
| where calls > 500   // CHANGE
| order by calls desc
```

By default Application Insights stores the client's address as `0.0.0.0` and keeps only an estimated place. The place is
that of the server used, not of the person. Keep the real addresses in the gateway's or the firewall's own logs.

### 6. A database login from a new address or program

Needs SQL auditing sent to Log Analytics.

```kusto
let audit = AzureDiagnostics | where Category == "SQLSecurityAuditEvents";
let known = audit
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | distinct server_principal_name_s, client_ip_s, application_name_s;
audit
| where TimeGenerated > ago(1d)
| summarize firstSeen = min(TimeGenerated), events = count()
    by server_principal_name_s, client_ip_s, application_name_s, LogicalServerName_s
| join kind=leftanti known on server_principal_name_s, client_ip_s, application_name_s
```

If the attacker was already in during those 30 days, they count as known, and so does the small network (256 addresses)
they logged in from, once they used it for a week and on two days. During an investigation, end that period at a
date you trust. The program's name is chosen by the client: a normal name proves nothing.

### 7. Serious alerts that nobody has looked at

Needs Defender for Cloud exported to the workspace, or Microsoft Sentinel.

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where AlertSeverity == "High" and Status == "New"
| project TimeGenerated, AlertName, CompromisedEntity, AlertLink
```

Send these to a person, by phone or chat. An alert that stays in a portal warns nobody.

### 8. Too many changes to the configuration

People save a few endpoints or data sources a day; a script saves hundreds. Look at the highest number of the last 90
days and set the threshold a little above it.

```kusto
let writes = dynamic(["CHANGE-SaveEndpoint", "CHANGE-SaveMcpServer", "CHANGE-SaveDataSource"]);
requests
| where timestamp > ago(1d) and name has_any (writes)
| summarize saves = sum(itemCount), succeeded = sumif(itemCount, success == true)
    by name, client_City, client_CountryOrRegion, bin(timestamp, 1h)
| where saves > 20   // CHANGE
```

### 9. Calls to internal addresses, cloud metadata or unexpected databases

A feature that calls an address chosen by the user (a data source, a webhook, an endpoint) can be turned against your own
network. It is called SSRF: the application asks on the attacker's behalf, for example for the cloud's access tokens.

```kusto
dependencies
| where timestamp > ago(1d) and data startswith "http"
| extend host = tolower(tostring(parse_url(data).Host))
| where host in ("localhost", "metadata.google.internal", "168.63.129.16")
    or ipv4_is_private(host) == true
    or ipv4_is_in_range(host, "169.254.0.0/16") == true
    or ipv4_is_in_range(host, "127.0.0.0/8") == true
| project timestamp, host, name, resultCode, success, operation_Id
```

Failed calls count too. Some are normal, such as a managed identity asking for its own token or a private endpoint: learn
which, exclude exactly those, and alert on every other one. For databases, look for servers you do not expect:

```kusto
let approved = dynamic(["CHANGE-my-server.database.windows.net"]);
dependencies
| where timestamp > ago(1d) and type has "sql"
| extend server = tolower(tostring(split(tostring(split(target, " | ")[0]), ",")[0]))
| extend server = trim_start("tcp:", server)
| where server !in~ (approved)
| summarize calls = sum(itemCount), firstSeen = min(timestamp), lastSeen = max(timestamp) by server, target
```

### 10. Any new origin, not only the ones you suspect

Searching only for the places already known hides the earlier ones. This looks at all of them.

```kusto
requests
| where timestamp > ago(90d)
| summarize firstSeen = min(timestamp), lastSeen = max(timestamp), calls = sum(itemCount), ok = sumif(itemCount, success == true)
    by client_CountryOrRegion, client_City
| where firstSeen > ago(30d)   // CHANGE
| order by firstSeen asc
```

The telemetry must be kept for longer than the period you search. Before you call a new origin an attacker, ask whether
an authorised security test was running.

## Test the answer, not only the status

A test of an agent must check what came back and who sent it:

- the answer contains something only the right model and documents can give, and is not the standard apology;
- the host called, read from the telemetry, is on the approved list;
- the endpoints in the database are the same as in the approved copy.

## When it happens

1. **Save the evidence, without delaying the block:** export logs, the configuration tables and the alerts; keep a
   restore point. **Look at once at how long the backups last:** if the last clean one is about to expire, extend the
   retention and restore it now to a separate database, on a server the attacker cannot reach. A longer retention does
   not bring back points that have already expired.
2. **Close:** the database's network, then stop the applications that call the hijacked endpoints.
3. **Check that it is closed, on the resource itself.** "Done" is not enough: read the setting back and try to connect
   from outside. For Azure SQL: `az sql server show -n <server> -g <group> --query publicNetworkAccess`.
4. **Change every secret the attacker could reach:** database passwords, gateway and function keys, model, search,
   storage and queue keys, OAuth secrets, MCP credentials, mailboxes. Do it after step 2, or the new ones may leak too.
5. **Look for what they left behind:** database users, firewall rules, forgotten applications, agents, MCP servers, data
   sources, OAuth consents.
6. **Restore and compare** with the approved copy.
7. **Legal and privacy, from the first hour and not at the end.** Under the GDPR (article 33) the controller notifies the
   authority within 72 hours of becoming aware of a breach, unless it is unlikely to put people at risk, and a processor
   tells its controllers without undue delay. Other duties may apply, such as NIS2. The lawyer and the data protection
   officer decide; record when each fact was known.
8. **Report** the addresses to their providers after access is closed and the evidence is saved. Do not connect to the
   attacker's hosts, not even to check them.

For step 5 in Azure SQL, database-level firewall rules can only be managed with T-SQL and are checked **before** the
server's. Run the first two queries in every database, `master` included:

```sql
SELECT * FROM sys.database_firewall_rules;
SELECT name, type_desc, create_date, modify_date FROM sys.database_principals ORDER BY create_date DESC;
-- in master:
SELECT * FROM sys.firewall_rules;
SELECT name, create_date, modify_date, is_disabled FROM sys.sql_logins;
```

While public access is disabled the rules cannot be edited. Note them down as evidence and plan their removal: they
could work again if somebody turns public access back on.

### Mistakes that cost time

- **Blaming the first hole you find.** A vulnerability in the code is a candidate. Compare its times with the times of
  the alerts and of the first damage before calling it the way in.
- **Believing the first start date.** Look for the first activity of every new origin, not only the known ones, over at
  least 30 to 60 days (query 10). The clean backup depends on that date: check it again each time the date moves.
- **Mixing facts and guesses.** Keep two lists, and write what would confirm each guess.

## Prevention checklist

**Endpoints**
- [ ] Exact list of allowed hosts and `https` only, checked when saving **and before every call**.
- [ ] The key is never sent to a host that is not on the list, redirects included.
- [ ] Managed identities instead of keys, with tokens sent only to approved hosts.

**External data sources, webhooks and anything that calls an address the user chooses**
- [ ] Only approved hosts; internal, loopback and metadata addresses refused after the name is resolved, redirects included.
- [ ] Only fixed or read-only queries, with credentials of the data source and never the platform's own.
- [ ] A separate permission to change them, a limit on how many can be saved, and an alert above it.

**Network**
- [ ] Private endpoint for the database, public access disabled.
- [ ] No `AllowAllWindowsAzureIps` rule: it admits every Azure customer, not only you.
- [ ] Outgoing traffic filtered; functions reachable only through the gateway.

**Database**
- [ ] Microsoft Entra sign-in only; the application's user has the least rights and is never the server's administrator.
- [ ] Auditing on, in production first, and sent where the administrator of the database cannot delete it.
- [ ] Backups kept longer than an attack can stay unnoticed: 7 days are few.

**API**
- [ ] One key per tenant; a request without a valid tenant is refused (fail closed), never let through.
- [ ] Separate permissions for reading and for changing the configuration.
- [ ] Rate limits, on anonymous routes too.

**Code and secrets**
- [ ] Only parameterised SQL, with a check in CI that refuses concatenated queries.
- [ ] Secret scanning of the repository and its history; after each exposure, proof that the secret was changed.

**Inventory and alerts**
- [ ] Every resource has an owner; old applications and deployments are switched off, not forgotten.
- [ ] High severity alerts reach a person, and somebody checks that they do.

## Sources

[Application Insights data model](https://learn.microsoft.com/azure/azure-monitor/app/data-model-complete) ·
[SQL audit log format](https://learn.microsoft.com/azure/azure-sql/database/audit-log-format) ·
[Azure SQL firewall rules](https://learn.microsoft.com/azure/azure-sql/database/firewall-configure) ·
[Azure SQL connectivity settings](https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings) ·
[Security alert schema](https://learn.microsoft.com/azure/sentinel/security-alert-schema)
