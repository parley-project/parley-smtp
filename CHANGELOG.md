# Changelog

## parley-smtp 2.0.0 (unreleased)

### Added (2026-12-30: the queue's history on the server's page)

- The server's web page has a History tab: each message with its latest event, searched by day, event and text, and
  every event of a message. `QueueHistoryReader` reads the files `QueueHistory` writes.

### Added (2026-12-30: a web page for the mail queue)

- `SmtpServer` has a web page (`getWebInterface`) that lists the messages waiting in the queue with their recipients
  and last results. A message can be read, tried again or deleted, and all of them tried at once. An application such
  as parley-server-admin shows the page while the server runs.

### Changed (2026-12-30: a login needs TLS unless you say otherwise)

- New setting `requireTlsForLogin`, **on by default**: AUTH is offered and accepted only on a connection using TLS
  (`538 5.7.11` otherwise), so a password is never sent in the clear. Mail is still accepted without TLS unless
  `requireTls` is on. A client that logs in without TLS, or a server with no key store, needs it set to `false`.

### Added (2026-12-30: usual ports in the settings)

- A new installation is offered ports 465 (TLS) and 587 (Require TLS), and the Ports setting lists the usual ports.

### Fixed (2026-12-29: mail signed only by the system key went out unsigned)

- With no domain holding a DKIM key of its own, as on a new installation, the queue signed nothing although the
  system key and its records were there.

### Changed (2026-12-29: the host name is with the ports)

- The Host name setting is described in the Ports section instead of Mail limits.

### Added (2026-12-26: the server asks for its domains' MX, SPF and DMARC records)

- The queue folder (`<prefix>.queue`) is a described setting.
- Each SMTP setting now sets its own field when it is given, so applying settings no longer re-reads all of them and replaces values set in code.
- As it already does for the DKIM key, the SMTP server hands over an admin request (`dns.record`) for each local
  domain's MX, SPF (`v=spf1 mx -all`) or DMARC (`p=none`) record that can't be found. A record that is there is left
  alone, whatever it says.

### Changed (2026-12-26: a domain's spam filter is the domain's own setting)

- Which spam filter a domain uses is the domain's `spam.filter` attribute in the user registry (`off`, a filter's id,
  or `default` for the server's own). The `spam.domains` setting still counts for a domain without it, and is copied
  into the attribute when the registry takes changes.

### Changed (2026-12-26: a user's maildrop follows from the user name)

- Mail for `name@domain` is in `domain/name` under the maildrop root (the name alone for a user of no domain). The
  `maildrop` attribute is no longer read, so two users can't share one maildrop.
- **Before upgrading:** move the mail of any user whose folder was elsewhere, such as a folder named by the whole
  address (`name@domain`), which was the default for a user with no `maildrop` attribute.

### Changed (2026-12-26: a shared queue is looked at every minute)

- A queue on a shared store listed its folder every 5 seconds. It now does so every 60 seconds, and the new setting
  `queue.syncInterval` changes that. Mail a server accepts is still delivered at once; another server's messages are
  picked up within the interval.

### Changed (2026-12-26: the user registry is made when the server starts)

- Making a mail server no longer makes its user registry, so a program that only asks a server for its settings
  doesn't open the registry. A registry that can't be made is now the server's startup error.

### Changed (2026-12-25: one mail signing key, made and published without handling keys)

- **The mail system has one signing key**, in the mail store (`.dkim/shared.key`), made by the first server that finds
  none. Every server on the store uses it. Its record name carries a few characters of the key (`mail-7f3a`).
  An installation that shares its primary domain's RSA key keeps that key and record name.
- **A domain without a key of its own signs only once its record can be looked up.** Until then the server hands the
  record over as an admin request (`dns.record`): one for every domain while none has it, then one for each domain
  still without it. Domains with their own `dkim.key` sign as before. The records are looked for as soon as the
  server starts, then every 30 seconds.
- **A server of `dnsServers` can have a port** (`127.0.0.1:8053`, `[::1]:8053`); without one it is asked on port 53.

### Added (2026-12-22: Require TLS per port)

- **Require TLS can be set on each port** (Ports, `requireTls`): `AUTH`, `MAIL` and what `EHLO` offers follow the port the client came in on. Empty is the server's setting.

### Changed (2026-12-22: the shared parts are AbstractMailServer's)

- `SmtpServer` extends parley-mail's `AbstractMailServer` (now a `ParleyServer`), which holds the shared settings, the store claim and the start and stop it had of its own. Its behavior and settings are unchanged.
- `SmtpStoreLocks` moved to parley-mail as `us.bringardner.parley.mail.store.MailStoreLocks`.

### Changed (2026-12-22: SmtpServer runs on ParleyServer)

- **`SmtpServer` extends parley-net's `ParleyServer`**, not parley-mail's `AbstractMailServer`, and is listed as a server type, so parley-server-admin can install it. `getSettingDescriptors()` describes every setting.
- **The mail root is the `dataStore` setting.** `parley.mail.root` (`ROOT_PROP`) is gone. The server claims the store when it starts, with parley-net's `StoreLocks`; its `sharedStore` setting (default `host`) says who else may use it. The store's `.parley-store.properties` is not read by SMTP.
- **The idle time is `maxIdleTime`**, the setting every Parley server has, in place of `timeout`; the default is still 5 minutes.
- **Shared settings:** `dataStore`, `sharedStore`, `hostname`, `keyStoreName`, `keyStorePassword` and `keyStoreType` can be set once for all the mail servers as `parley.mail.<name>`, in `parley-mail.properties` or wherever settings are read; a server's own value wins. No other name falls back to `parley.mail.*`, and the `parley.mail.tls.*` key store is not read.
- **The queue's settings are the server's.** `queue.properties` is not read (a warning says so) and `MailQueue.readSettings` and `writeSettings` are gone. Set `smartHost`, `retry`, `resolver` and the rest under each server's prefix.
- **`start()` doesn't throw when the server can't start:** use `startAndWait` or `getStartupError()`.
- The mail store's JMX bean is gone. The queue's stays.

### Fixed (2026-12-22: a process without a UTF-8 locale, and delivery errors)

- **SMTPUTF8 is offered only where a non-ASCII mailbox can be stored.** With the mail store on local files and a file name character set that can't write every name (no UTF-8 locale), EHLO leaves it out, `MAIL ... SMTPUTF8` is refused with `555 5.5.4`, and the server logs a warning. This includes relaying to non-ASCII addresses. A database store is not affected. (`SmtpServer.isSmtpUtf8Available()`, `canStoreAnyName`.)
- **An unexpected error while delivering counts as a failed attempt**, so it is retried later and the sender is told in the end. Before, the message was tried again every second, for ever.
- The tests run with `LANG=C.UTF-8`.

### Changed (2026-12-19: no roles in the existing SmtpServer)

- **`SmtpServer` has no relay or submission role.** The ports differ only by transport settings (port, implicit TLS) and by the prefix a server reads its settings from. Removed: `submissionServer(boolean)`, `isSubmission()`, `setSubmission(boolean)`, the constructor `SmtpServer(int, String, boolean, boolean)` (use `SmtpServer(int, String, boolean, String prefix)`), the `isLoginRequired()` override, and the fallback to another prefix for a setting (`shareSmtpSettings`, `inheritedSetting`): **each server reads only its own prefix**, so `hostname` and the like must be set under every prefix that runs.
- **"May relay"** is a login with the `write` permission or an address in `relayNetworks`. A client that may relay may send to other domains and gets `Date` and `Message-ID` added when missing. A client that may not relay is refused whole at DATA (and the first BDAT) with `554 5.7.1 Relay access denied: log in to send to other domains` if any recipient is outside the local domains; RCPT no longer refuses for that. The block list, the HELO name check and the reverse DNS check moved from connect, EHLO and MAIL to DATA for these clients (`451` for a temporary refusal).
- **`requireTls`** now refuses MAIL before STARTTLS on every server. MAIL no longer requires a login. Implicit TLS is never refused.
- **The login time limit** (default 5 minutes, `getDefaultLoginTimeLimit()`) ends for one connection when MAIL starts (`SessionState.waiveLoginTimeLimit`, parley-net), as well as at login.

### Added (2026-12-19: maxNonMailCommands)

- `maxNonMailCommands` (default 20, `0` is no limit; `setMaxNonMailCommands`): more NOOP, RSET or VRFY than this since the last MAIL gets `421 4.7.0` and the connection is closed.

### Added (2026-12-12: a cache for the JDK resolver's MX answers)

- **`DnsMxResolver` (the JDK's DNS provider, the default resolver) keeps the MX answers it gets**, so a domain asked again is not looked up again: it opened a new JNDI context for every lookup. The JDK gives no record lifetimes, so a domain's MX records are kept for `mxCache.expireAfter` (default 5 minutes) and a domain that doesn't exist, or has neither MX nor address, for the shorter `mxCache.notFoundExpireAfter` (1 minute); a timeout or server failure is never kept, and the order among equal preferences is still chosen at random for each message. Uses `ExpiringCache` from parley-core.
  - **Settings** (the queue's `queue.properties`, or one server's own under its prefix, which wins; the submission servers take the relay's): `mxCache.maxEntries` (default 10,000; `0` is no cache), `mxCache.expireAfter`, `mxCache.notFoundExpireAfter` and `mxCache.share` (servers that name the same share use one cache). **On by default, each SMTP server with a cache of its own.** In code: `setCache(maxEntries, expireAfter, notFoundExpireAfter)` and `useSharedCache(name, ...)`; a resolver you make yourself has no cache until you set one.

### Added (2026-12-12: a cache for the forwarders' answers)

- **`ParleyDnsMxResolver` in stub mode (the servers of `dnsServers`) can keep the answers it gets** in a parley-dns `Cache`, so a name asked again is not sent to the DNS servers again for as long as its records' lifetimes allow (MX, A, AAAA, and the DKIM, SPF and DMARC lookups). A name error (NXDOMAIN) and an empty answer are kept as RFC 2308 says; a timeout or server failure never is. The iterative mode is unchanged (it has parley-dns's own cache).
  - `setCache(Cache)` gives a resolver a cache of its own or the same one as another (null, the resolver's default, is none); `useSharedCache(name, maxEntries)` gives every resolver that asks for the same name, the same DNS servers in the same order and the same port one cache (a resolver with other servers or another port under that name gets its own, so answers of different servers are never mixed).
  - **Settings**: `dnsCache.maxEntries` (default 10,000; `0` is no cache) and `dnsCache.share` (a name), in the queue's `queue.properties` or, for one server, under its prefix (`parley.mail.smtp.dnsCache.maxEntries`; a server's own setting wins; the submission servers take the relay's). Without them each SMTP server that uses `dnsServers` has a cache of its own; naming the same share makes the three servers use one.

### Changed (2026-12-12: Dnsbl uses the shared ExpiringCache)

- The block list cache (`Dnsbl`) now uses `us.bringardner.parley.core.cache.ExpiringCache`. An answer, listed or not, is still kept for 10 minutes, a lookup that failed is still not kept, and at most 10,000 addresses are kept; but when the limit is reached the address used least recently is dropped, where before every answer was dropped at once and a flood of different addresses (a spam run) made the next connections ask every block list again. The lifetime uses the monotonic clock, so a change to the system time no longer shifts it.


### Added (2026-12-12: allow and deny lists)

- **Allow, deny and junk lists** of a user and of a domain, kept as the attribute `accessList` of that user or domain in the user registry (`AccessList`). An entry is `allow`, `deny` or `junk` and a value, entries separated by `;`: `deny 192.0.2.0/24;junk spammer@example.org;allow example.net`. The value is a client address or CIDR network, the envelope sender's address, or the envelope sender's domain (with its subdomains).
  - `deny` refuses that recipient at RCPT (`550 5.7.1`); the other recipients of the message are still accepted. `junk` accepts the mail and delivers it to that recipient's Junk mailbox (the recipient's `junk` flag is kept in the queue file, and aliases it expands to keep it).
  - `allow` exempts the mail from the checks made after the recipient is known: the limit per client address on recipients, and the spam filter (when every local recipient allows it). An allow of the client's *address* also lifts a failed DMARC check; an allow of a sender or a domain never does, since anyone can claim to be that sender.
  - In one list deny beats junk, which beats allow. The user's list is used when any of its entries matches, otherwise the domain's. An alias has only the domain's list. A list is at most 200 entries. Connection-level checks (blocklists, reverse DNS, HELO, login ban, SPF reject) are not changed by the lists.
  - A registry that can't be read when the list is wanted is a warning in the log, and the mail is accepted as before.

### Added (2026-12-12: limits on a logged-in user)

- **A logged-in user is limited by name** in what they send, as a client address already was. The checks of an address were skipped for every client that may relay, so a stolen login could send without limit. The limits are the SMTP server's settings (each of `smtp`, `submission` and `submissions`):
  - `rate.userMessagesPerMinute` (default 30) and `rate.userRecipientsPerMinute` (default 100): the MAIL and RCPT commands of one user in a minute.
  - `rate.userMessagesPerDay` (default 1000) and `rate.userRecipientsPerDay` (default 2000): the same in 24 hours.
  - 0 turns a limit off. A command over a limit is answered `450 4.7.1` (try later), and a line at WARN names the user. `checks.logOnly` makes the limits only log.
  - The user name is counted whatever the client address and whatever the port, with the case of the name ignored. Each server counts for itself, in memory, so two servers that share users each allow the limit, and a restart starts the counts again.
  - `ConnectionChecks.checkUserMessageRate` and `checkUserRecipientRate` give the same to code.

### Added (2026-12-12: the refusal line of a banned or busy connection)

- **`421 4.7.0` is the line a refused connection is given** (`DEFAULT_SERVER_BUSY_MESSAGE`; `setServerBusyMessage` still overrides it). It is sent when the address is banned for too many failed logins (parley-net `loginBanFailures`, `loginBanWindow`, `loginBanTime`) and when `maxConnections` or `maxConnectionsPerClient` is reached, which used to close the connection without a word.

### Changed (2026-12-10: aliases, forwarding and DKIM keys are in the user registry)

- **Aliases** are attributes of the users and groups that have them (`alias.NAME=true`), looked up in the registry as mail arrives; the queue's `aliases` file is no longer read (a warning says so). `DeliveryConfig.findAliasMembers` finds an alias's members; `addAlias` is for a program that sets up its own, and those need no question to the registry. `loadAliases` and `setAliases` are removed; `parseAliases` stays, to read an old aliases file.
- **A user's `forward` attribute** sends a copy of its mail to each address it lists (separated by `;`); the user's own mailbox keeps the mail too.
- **A domain's DKIM key** is its `dkim.selector` and `dkim.key` attributes in the registry; the queue's `dkim.keys` is no longer read. The shared key is the primary domain's (the domain with `primary=true`) when it has a key; `dkim.shared` is no longer read. A reload reads them with the domains.

### Changed (2026-12-05: parley-json)

- **JSON comes from parley-json-api** (with parley-json as the implementation at run time) instead of a private parser in `spam/Json`, which is removed. The history lines are written with `PlainJson` (the same text as before). rspamd's answer is read with the `Json` tree API, so a whole-number score (`"score":0`) is a number, as it always was, and a duplicate member name or a number out of range in the answer is now an error (the old parser took the last duplicate).

### Changed (2026-12-02: the DataStore)

- **`FILE_SOURCE_PROP` is removed**, with the `fileSource` setting; the SMTP server's root is a path inside the suite's DataStore (`parley.mail.dataStore`, see parley-mail).

### Changed (2026-11-29: parley-dns resolves from the root servers, not /etc/resolv.conf)

- **Without `dnsServers`, `resolver=parley-dns` resolves from the root servers**, as `parley-dns-iterative` does (IANA's
  list in the parley-dns jar; a `root.hints` in the parley-dns directory replaces it). It read `/etc/resolv.conf`,
  which doesn't exist on every platform and doesn't name forwarders worth relying on. `dnsServers` is now only for
  forwarders you choose.
- **`ParleyDnsMxResolver()` and `ParleyDnsMxResolver.systemServers()` are removed**; the DKIM, SPF and DMARC checks
  with no DNS set use `ParleyDnsMxResolver.iterative()`.

### Changed (2026-11-29: no java.io.File overloads)

- **`DkimKeys.privateKey(File)` and `PublicSuffixList.load(File)` are removed** (the `FileSource` versions, new in
  2.0.0, read the same files, on any file system). For a local file:
  `DkimKeys.privateKey(FileSourceFactory.getDefaultFactory().createFileSource(path))`.

### Changed (2026-11-22: the files the settings name are read through FileSource)

- **DKIM key files, the aliases file and the public suffix list** are read through FileSource, as a path on the
  file system the server uses or as a `filesource:` URL (`FileSourceFactory.resolve`). The DKIM keys were read from
  the local disk with `java.io.File` whatever file system the mail was on, and the aliases file took a path only,
  so a mail store in a database could not name them. `Dkim.addSigners(list, headers, factory)`,
  `Dkim.parseSigners(list, headers, factory)`, `DkimKeys.privateKey(FileSource)` and
  `PublicSuffixList.load(FileSource)` are new; the earlier methods use the default file system, as before.
  `DkimKeys` (the command that makes a key) takes a path or a `filesource:` URL. A URL is never written
  to a log message (its query can hold secrets).

### Changed (2026-11-11: session IDs in the log, To-Do 19.7)

- **A message can be followed through the log.** The session that takes a message in logs, at INFO,
  `[SmtpServer-812] Queued MWC3C9SW14D56 from <a@x.test> to <b@y.test> (1234 bytes)` (at most 10
  recipients are named). The queue then delivers the message with its queue ID as the log ID, so
  everything logged during delivery starts with `[MWC3C9SW14D56]`, whichever object logs it.
- **QUIT says so in the log**: the server's disconnect line for a session the client ended reads
  `Disconnected (client quit) after ...`.

### Changed (2026-11-10: logging through System.Logger, To-Do 19.5)

- **Logging through `System.Logger`** (parley-core): `SmtpRequestProcessor` logs under its class
  name (no longer `SmtpRequestProcessor`); levels are set per object with `setLogLevel`. `SmtpServer` no longer calls
  `finishInit()` (removed from parley-mail), so it no longer sets INFO on itself.

### Changed (2026-11-08: logging through ILogger, To-Do 19.1 and 19.2)

- **Logging goes through parley-core's ILogger**: `MailQueue` and `QueueHistory` are `BaseObject`s now and
  no longer log through System.Logger. The pom declares parley-core directly, since the module uses it.

### Added (2026-11-08: the sender check, To-Do 16.8)

- **A logged-in user's sender addresses are checked** (MAIL FROM and every address in the From: header): their own
  address and aliases that list them are allowed; any other address needs the new `sendAs` permission on the server
  as a whole (`SmtpCommand.SEND_AS`, `SEND_AS_PERMISSION`). Refused: `553 5.7.1` at MAIL FROM, `550 5.7.1` after DATA
  (before DKIM signing); `451 4.7.0` when the registry can't answer. Before this, a logged-in user could send as any
  address, and mail for a hosted domain was signed with that domain's DKIM key. Sessions with no login
  (`relayNetworks`, mail from outside) are unchanged.
- **`SmtpRequestProcessor.checkSender(MailAddress)`** and **`HeaderFields.addresses(String)`** (every address of an
  address field, groups included).

### Changed (2026-11-06: users, logins and permissions come from parley-iam)

- **parley-smtp uses parley-iam and the new parley-net**: the server's user registry (a parley-iam `UserRegistry`,
  from `parley.mail.users` or `authenticationProvider`) checks AUTH and is where local recipients are looked up.
  `SmtpCommand.SEND_PERMISSION` is a `ParleyPermission` (`write`), and `BaseCommand.getPermission()` returns one.
- **AUTH replies**: `535 5.7.8` for bad credentials or a user without the send permission; `454 4.7.0` when the
  registry can't answer now, for the login or for the send-permission check (never `535` for that, and not counted).
- **Failed logins are counted by parley-net** (the session's login limits: the delay before the `535`, and the
  `421 4.7.0` close after `maxLoginAttempts`, now sent from `replyTooManyLoginFailures()`). Removed: SMTP's own
  counting and `loginFailedDelay()` calls.
- **`SmtpSaslAuthenticator` extends parley-mail's `MailSaslAuthenticator`** and adds the send-permission check; a
  SCRAM login is finished with its `verified(user)`, and a failed exchange is counted with `exchangeFailed(reason)`.
- **`SmtpRequestProcessor.login(user, password)` returns an `AuthenticationResult`** (it returned a boolean).
  Removed: `loginVerified(String)` (use `SmtpSaslAuthenticator.verified`) and `isLoginUnavailable()` (the
  UNAVAILABLE result replaces it).
- **`DeliveryConfig.getUserRegistry()` / `setUserRegistry(UserRegistry)`** replace `getAccessControl()` /
  `setAccessControl(IAccessControlList)`. Local delivery reads the `maildrop` attribute of the principal (it was a
  parameter); a group is not a recipient.


### Changed (2026-11-03: To-Do 15.3)

- **`main` registers each server's store bean**: while they run, the servers `main` runs have their stores as
  `us.bringardner.parley:type=MailStore,name=<id>` (smtp, submission, submissions) on the platform MBean server (parley-mail's
  `MailServerMain`), so their mailbox ACLs can be managed without an application.

### Changed (2026-11-03: the launcher moved to parley-mail-admin)

- **`SmtpProviders` (the providers smtp, submission, submissions) moved to parley-mail-admin** with the launcher, which runs the mail suite; this module
  registers no server providers. Its `main` runs its servers alone in one process with parley-net's `ServerMain.run`
  (its settings file and the command line, as system properties; the implicit TLS server only when there is a TLS
  key store), not through the launcher.

### Changed (2026-11-02: parley-net's IAccessControlList.close, To-Do 3.3)

- **Local delivery uses the server's access control list of the current start**: a list the server made from its
  `authenticationProvider` setting is closed when the server stops and made again when it starts, so the queue the
  server made is given the new one at each start.

### Changed (2026-11-02: durations and the smart host's names, To-Do 2.19)

- **Times are durations, with the unit in the value** (`30s`, `5m`, `4h`, `5d`; parley-core's `Durations`). A number
  without a unit is **milliseconds**, so a 1.x `retry=1,5,15` must become `retry=1m,5m,15m` (a wait under a second
  gets a warning).
  - The queue's `maxAge` (was `maxAgeHours`), `delayWarning` (was `delayWarningHours`), `dmarc.reportInterval` (was
    `dmarc.reportIntervalHours`) and `retry` (was minutes). A wrong value refuses the queue, naming the setting.
  - Each SMTP server's `timeout`, `pregreet.delay` (was `pregreet.millis`) and `spam.timeout` (was
    `spam.timeoutMillis`). The spam engine gives providers their limit as `SpamProvider.TIMEOUT` (`timeout`, was
    `TIMEOUT_MILLIS`, `timeoutMillis`); `Spam.getTimeoutMillis()`.
- **The queue's smart host is `smartHost.*`**: `smartHost` (the host only; a `host:port` value refuses the queue),
  `smartHost.port` (default 587), `smartHost.user`, `smartHost.password` (where the password is kept, as before),
  `smartHost.auth` and `smartHost.tls`, replacing `relayHost`, `relayUser`, `relayPassword`, `relayAuth` and
  `relayTls`. Who may relay through the server stays `relayNetworks`.
- **The smart host's password is resolved as SMTP's** (`SmtpServer.CREDENTIALS_ID`, `smtp`), with the host and user,
  so `parley.credentials.smtp.keyStore` (parley-files) chooses its key store.
- The queue's old names are no longer read; each one still in `queue.properties` gets a warning naming its new one.
  The renamed server settings are in `META-INF/parley/settings.list`, so the start-up check names theirs too.
- parley-dns's root servers file is `root.hints` (was `sbelt.prop`) in the docs of the iterative resolver.

### Changed (2026-11-01: parley.servers says which servers run, To-Do 2.12)

- **`submissions` runs on 465 when `parley.servers` lists it** and it has a TLS key store (skipped with a warning while
  it has none); `parley.mail.submissions.port` is only its port, and port 0 no longer turns a server off.
- **No relay with implicit TLS**: `parley.mail.smtp.secure` (the relay on implicit TLS, on `parley.mail.smtps.port`,
  whose default was 25) and `parley.mail.smtps.port` are no longer read; a warning says so. RFC 8314's implicit TLS
  is submission's (`submissions`); the relay is SMTP with STARTTLS.
- **No relay with implicit TLS in code either** (To-Do 2.17): `new SmtpServer(port, name, true)` and
  `new SmtpServer(port, name, true, false)` throw IllegalArgumentException, as does `setSubmission(false)` on a
  submission server with implicit TLS; `SmtpServer.SMTPS_PREFIX` is removed. Use `submissionServer(true)`.

### Changed (2026-10-26: each server alone, shared assets carry their own settings)

- **Each SMTP server reads only its own settings, under its own prefix**, and the queue carries its own:
  - A server's settings are about its port: `hostname` (required; no default from the machine's name),
    `requireTls`, `relayNetworks`, the limits, the checks of incoming mail and its queue, `<prefix>.queue`
    (default `.smtp-queue` under the maildrop root). A submission server reads `parley.mail.submission.*` from
    the start (it used to read the relay's settings).
  - Whether a server is a relay or a submission server comes from how it is made
    (`new SmtpServer(port, name, secure, submission)`); the setting `parley.mail.smtp.submission` is gone.
  - The queue's settings are in `queue.properties` in its directory, without a prefix: `hostname` and `domains`
    (required), the smart host (`relayPassword` must name where the password is kept, `@keychain:...`,
    `@file:...` or `@env:...`), the resolver, DKIM signing, ARC sealing, DMARC reports, workers, retry and the
    history. They replace `parley.mail.smtp.domains`, `.relayHost`, `.queue.workers`, `.dkim.keys` ... and
    `parley.mail.smtp.queue.history*`. A queue without them isn't used.
  - Each server opens its own queue; servers given the same queue share it through the store's locks, as servers
    in separate processes would. The JVM-wide shared queue (`SmtpProviders.SharedQueue`) is gone, and each
    server's queue is the JMX bean `MailQueue,name=<its id>`.
  - No setting is derived from another: the domains aren't the host name, DMARC reports need
    `dmarc.reportOrgName` and `dmarc.reportEmail`, and ARC seals only with an `arc.domain`.

### Added
- **The settings this module reads are listed** in `META-INF/parley/settings.list`, so a Parley server's
  start-up check (parley-net's `KnownSettings`, To-Do 2.16) knows them and warns only about a setting
  nothing reads. A test checks the list has every name the code here reads.
- **Spam providers, found at run time** (`us.bringardner.parley.smtp.spam`): after a message from outside is received
  (with its SPF/DKIM/DMARC results already in the headers) and before it is accepted, the SMTP server asks a spam
  scanner for a `SpamVerdict` (score, spam or not, the scanner's own action, the rules that matched).
  - **The API**: a `SpamProvider` describes a kind of scanner (`getId`, `getTitle`, `getDescription`, `getFeatures`:
    `CHECK`, `LEARN`, `STATUS`; `getSettings`, the same `ConnectionSetting`s FileSource connections use, with kinds,
    defaults, choices, secrets and advanced settings; `validate`) and makes a `SpamFilter` (`check`, `learn(request,
    spam)`, `status()` giving a `SpamStatus`: reachable, version, message).
  - **Discovery** is as FileSourceFactory's (parley-core's `Plugins`): `SpamProviders` finds the classes listed in
    `META-INF/services/us.bringardner.parley.smtp.spam.SpamProvider` in the class path and the plugin folders, and
    `SpamProviders.register` adds one by code. No provider is known by name: this module's own `none`, `rspamd` and
    `spamassassin` are listed in its services file like any plug-in. `SpamProviders.test` asks a provider's scanner
    whether it answers with a form's settings.
  - **Providers included**: `none` (checks nothing); `rspamd` (`/checkv2`; learning through its controller; `/ping`
    for the status and version); `spamassassin` (spamd SYMBOLS; learning with TELL, which needs spamd's
    `--allow-tell`; PING for the status).
  - **Settings are the SMTP server's own** (`spam.*` under its prefix, `parley.mail.smtp.spam.*`; only the server that
    receives mail from other servers checks): `enabled` (default false), `provider` (default `none`),
    `rejectScore` / `quarantineScore` (when set, the score decides; otherwise the provider's action, or Junk for what it
    calls spam), `maxSize` (2 MB), `timeoutMillis` (5000) and `<id>.<key>` for each provider's own (`rspamd.url`,
    `rspamd.password`, `rspamd.controllerUrl`, `spamassassin.host`, `.port`, `.user`). They are read when the server
    starts; settings that are wrong are logged and the earlier ones kept.
  - **Per-domain overrides are the queue's** (`spam.domains` in `queue.properties`, `example.com:off,other.org:rspamd`:
    a recipient domain's own choice, which also works when checking is off for the rest), and are read again by a reload
    of the queue, so the Domains page applies them at once.
  - A message is refused (550 5.7.1), deferred (451 4.7.1), delivered to Junk, or accepted with `X-Spam-Flag`,
    `X-Spam-Score`, `X-Spam-Status` and `X-Spam-Checker` (the sender's own fields of those names are removed). Recipients
    with different providers are checked once per provider and the mildest outcome wins. A provider that fails or is slow
    never stops mail: it is accepted unscored and the failure is logged. Mail from relay clients is not checked.
- **Checks of the client before any mail** (relay ports; all off by default, skipped for clients that may relay by
  a trusted network or a login), settings under the server's prefix:
  - `dnsbl.zones` (comma separated): a connecting address listed in a DNS block list gets `554 5.7.1` and is
    disconnected. Private addresses are never asked; `127.255.255.x` answers (a refused query) and DNS failures
    are not listings; answers are kept for 10 minutes. Not made on a submission port.
  - `rdns.require`: MAIL is answered `450 4.7.25` if the client address has no PTR name that resolves back to it.
  - `helo.check`: HELO/EHLO is answered `550 5.7.1` for a name that is not fully qualified (or an address literal)
    or that is this server's name or one of its domains.
  - `pregreet.millis`: wait this long before the greeting; a client that sends first gets `554 5.5.0`.
  - `rate.connectionsPerMinute`, `rate.maxConcurrent` (`421 4.7.0` at connect), `rate.messagesPerMinute` (MAIL) and
    `rate.recipientsPerMinute` (RCPT) (`450 4.7.1`), per client address.
  - `checks.logOnly`: report what would be refused without refusing, to try a rule on live mail first.
  `SmtpServer.getConnectionChecks()` gives the same settings to code (`us.bringardner.parley.smtp.abuse`).
- **`historyFileSource`** (queue setting): the file system the history's folder is on, a FileSource type id such as `FileProxy`
  for local disk; default the mail root's. It needs `historyDirectory` unless it is the mail root's own type.
  `QueueHistory.folder(mailRoot, fileSource, directory)` finds the folder, for an application that reads the history.
  A mail store in a database no longer has to hold the log: on B1 (500 messages, MySQL) the log was 3 of 7 `file_data`
  inserts and 3 of 23 commits per message.

- One DKIM key for every domain: the queue setting `dkim.shared` names the domain whose key signs mail from each
  local domain without a key of its own, with the same selector and that local domain as d= (DMARC alignment).
  With Parley DNS each domain inherits the key's record from the primary domain's zone, so it needs no zone file.
  `Dkim.setShared`/`sharedSignerFor`, `DkimSigner.forDomain`, `DeliveryConfig.localDomainOf`/`dkimSignerFor`; the
  queue's reload reads it again too, and refuses a shared domain with no key.

- `MailQueueMXBean.reload()` (and `MailQueue.reload()`): the queue reads its domains, aliases file and DKIM keys
  again and uses them at once, with no restart. Every one is read before any is used, so nothing changes when
  one can't be read. `DeliveryConfig.setLocalDomains`, `setAliases` and `parseAliases`, and `Dkim.setSigners`
  and `parseSigners`, replace them whole. parley-mail-admin calls it after a domain, alias or DKIM change.

- **`SmtpProviders`**: parley-net `ServerProvider`s `smtp`, `submission` and `submissions`, so SMTP runs alone or with
  other servers in one process (parley-net's `ServerMain`), and is managed with JMX. Each server's queue is the JMX bean
  `us.bringardner.parley:type=MailQueue,name=<id>` (`MailQueueMXBean`, `QueuedMessageInfo`, `QueuedRecipientInfo`).
  Each SMTP server's JMX bean lists its open connections (parley-net's `ParleyServerMBean.getConnectionList()`).
- **The queue's history** (`QueueHistory`): every `QueueEvent` as a JSON line in `<root>/.smtp-history/smtp-YYYY-MM-DD.jsonl`,
  30 days kept (`parley.mail.smtp.queue.history`, `.historyDirectory`, `.historyDays`). `SmtpServer.getQueueHistory()`.
  Written through the mail root's FileSource (any store), a line at a time with the file closed again, so
  processes sharing a queue write the same files.
- The DMARC reporter of a queue SMTP servers share stops with the last of them, not the first.

### Changed

- `SmtpServer.main` runs the providers with `ServerMain.launch`: `parley-mail.properties` is read before
  `parley-smtp.properties`, and `submissions` runs when `parley.mail.submissions.port` is set. With every port 0 it
  says there is nothing to run.
- **`SmtpServer.main` runs the server as a service** with parley-net's `ServerMain.run`: settings from the command
  line (which wins) and `parley-smtp.properties` in Parley's administrator folder (`/etc/parley`, or the file the server's
  `configFile` property names); it stops on SIGTERM; the relay and the submission servers start and stop together; a failed start exits with 1.
  With `parley.mail.smtp.port=0` it runs only the submission servers (the queue runs with them) instead of
  listening on a random port; with every SMTP port 0 it refuses to start.

### Changed (needs a configuration change)

- **Property names** (Parley 2.0.0; the old names are no longer read): `JSmtp.*` is `parley.mail.smtp.*`
  (`parley.mail.smtp.domains`, `.relayHost`, `.dkim.keys`, `.queue.retry` ...), and the maildrop root is the shared
  `parley.mail.root` / `parley.mail.fileSource`. `JSmtp.properties` is `parley.mail.smtp.configFile`.
- Each listener reads its own settings (key store, limits, access control) with its prefix: `parley.mail.smtp`
  (was `SmtpServer`), `parley.mail.submission` for a submission server and `parley.mail.submissions` with
  implicit TLS (`setSubmission(true)` switches the prefix). `JSmtp.submissionPort` / `JSmtp.submissionsPort` are
  `parley.mail.submission.port` / `parley.mail.submissions.port`.
- `JSmtp.loginFailureDelay` is now the server's `loginFailureDelay`.

### Added

- **Queue events** for an application's history of the queue: `MailQueue.addQueueListener(QueueListener)` reports
  `QueueEvent`s: QUEUED, then per recipient DELIVERED, DEFERRED, FAILED or EXPANDED after each attempt, and
  COMPLETED when the message leaves the queue (DELETED for `delete`).
- **Administering the queue:** `MailQueue.getEntry(id)`, `getContent(id)` (the message, to read), `retry(id)` (one
  message now) and `delete(id)` (remove a message without delivering or bouncing it; never one being
  delivered). `QueuedRecipient.getNextAttempt()`.
- **Virtual domains:** with several local domains, an alias or user can belong to one domain (an alias
  `sales@example.com`, a user named `tony@example.com`); those without a domain still receive mail for every local
  domain. Aliases are looked up before users, and the full address before the local part (`+detail` ignored as
  before) (`LocalDelivery.find(MailAddress)`, used by RCPT and local delivery).

### Fixed

- `SmtpStreams.CrlfOutputStream.write(byte[], int, int)` writes the bytes between line ends as one
  block instead of a byte at a time (the output is the same).

## parley-smtp 1.1.0 (unreleased)

### Added

- When the access control list can't answer (its database is down): AUTH gets `454 4.7.0` (RFC 4954, try again
  later), not counted as a failure (`SmtpRequestProcessor.isLoginUnavailable()`); RCPT TO a local user gets
  `451 4.3.0` instead of "user unknown", and queued mail for local users is tried again later instead of
  bounced.
- **SCRAM-SHA-256 and SCRAM-SHA-1** for `AUTH`, offered in EHLO when the server's access control list keeps SCRAM
  credentials for every user (parley-net 1.1.0: `FileBasedAcl --scram`, or parley-net-acl-jdbc). The user is
  logged in with `SmtpRequestProcessor.loginVerified(user)` after the proof, with the same permission checks as a password login.
- **Several servers on one queue** (parley-mail 1.1.0's `parley.mail.sharedStore`): each delivery pass holds the
  message's lock (`queue/<dir>/<id>`, through parley-net's locks), skips a message another server holds, and
  starts from the envelope on disk; a shared queue picks up the other servers' messages every few seconds
  (`MailQueue.setSyncInterval`, `isShared()`) and removes only temporary files over an hour old.
- DMARC reports in a shared directory: logs per server, one server sending at a time, one report per domain with
  every server's evaluations, and `.last-sent` for one timed sending per interval (`DmarcReporter.flushIfDue()`).

### Changed (no code change needed)

- Local delivery goes through parley-mail's `MailStore.deliver`, the one way new mail gets into a store.
- The queue starts after the server has claimed the store (`AbstractMailServer.storeClaimed()`) and stops before
  the claim is given up (`releasingStore()`).
- An envelope is written to a temporary file of its own and replaces the old one in one step where the store can.
- A flush sends one aggregate report per policy domain, whatever log files its evaluations are in.
- Dependencies: parley-mail and parley-net 1.1.0; their tests jars for tests (the shared test users and helpers). No longer parley-pop3, even for
  tests.

## parley-smtp 1.0.0 (2026-10-16)

The SMTP server, queue, DKIM, SPF, DMARC and ARC code of BjlEmail (`us.bringardner:bjl_email`
1.0.0-SNAPSHOT, never released) is now **parley-smtp**, part of the Parley library family.

### Changed (needs a code change)

- Maven coordinates: `us.bringardner.parley:parley-smtp`.
- Packages: `us.bringardner.net.smtp` (and `.dkim`, `.dmarc`, `.queue`, `.server`, `.spf`) is now
  `us.bringardner.parley.smtp`.
- `BjlDnsMxResolver` is now `ParleyDnsMxResolver`.
- `LocalDelivery` uses the mail store from parley-mail (`us.bringardner.parley.mail.store`) and its
  `MailboxConstants` instead of the IMAP module, so SMTP no longer depends on IMAP.
- Module name (`Automatic-Module-Name`): `us.bringardner.parley.smtp`.
- Dependencies: `parley-mail`, `parley-net`, `parley-dns`; `parley-pop3` and snakeyaml for tests only.

### Changed (no code change needed)

- `JSmtp.resolver` takes `parley-dns` and `parley-dns-iterative`; the old `bjldns` and
  `bjldns-iterative` still work.
- The server's greeting, `Received:` headers and DMARC report `User-Agent` say `Parley` instead of `BjlEmail`.

### Added

- `JSmtp.relayAuth` / `DeliveryConfig.setRelayAuthMechanisms`: SASL mechanisms for logging in to the
  smart host, best first (SCRAM-SHA-256, SCRAM-SHA-1, CRAM-MD5, PLAIN, LOGIN). The first one the
  smart host offers is used. The default (none) is AUTH PLAIN as before.
- `SmtpClient.authenticate(ISaslClient)`, `chooseSasl(...)` and `getCapabilities()` (the EHLO
  extensions as a parley-net `CapabilitySet`). A SCRAM login fails if the server says 235 without
  having proved it knows the password.

### Internal

- AUTH runs through parley-net's `SaslServerDriver`, with `SmtpSaslAuthenticator` supplying the
  login, and the EHLO extension list is built from a `CapabilityRegistry`. The replies, status
  codes and the advertised `AUTH PLAIN LOGIN` are the same as before. Requires a parley-net that
  has the `capability` and `sasl` packages.
- The session state checks (HELO before MAIL, MAIL before RCPT, ...) stay in the commands: BDAT
  must read and discard its chunk before it can answer a bad sequence, and DATA with no
  recipients is a 554, not a 503, so a state check ahead of the command doesn't fit SMTP.
- `SmtpStreams.DotStuffingOutputStream` is parley-io's `DotStuffingOutputStream` with bare CR
  normalized; the stuffing logic is no longer duplicated here. Requires a parley-io that has it.

### Unchanged

- The `JSmtp.*` / `SmtpServer.*` properties and the queue files on disk (header `BJLQUEUE 1`).
