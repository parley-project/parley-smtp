package us.bringardner.parley.smtp.server;

import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.net.server.ServerMain;
import us.bringardner.parley.mail.server.AbstractMailServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;


import us.bringardner.parley.core.util.AddressMatcher;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.mail.Message;
import us.bringardner.parley.net.IProcessor;
import us.bringardner.parley.net.IProcessorFactory;
import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.SMTP;
import us.bringardner.parley.smtp.dkim.Dkim;
import us.bringardner.parley.smtp.dkim.DkimSigner;
import us.bringardner.parley.smtp.dkim.Arc;
import us.bringardner.parley.smtp.dmarc.Dmarc;
import us.bringardner.parley.smtp.dmarc.DmarcReporter;
import us.bringardner.parley.smtp.dmarc.PublicSuffixList;
import us.bringardner.parley.smtp.abuse.ConnectionChecks;
import us.bringardner.parley.smtp.spf.Spf;
import us.bringardner.parley.smtp.queue.DnsMxResolver;
import us.bringardner.parley.smtp.queue.ParleyDnsMxResolver;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.QueueEntry;
import us.bringardner.parley.smtp.queue.QueueHistory;

/**
 * An SMTP server (RFC 5321, following draft-ietf-emailcore-rfc5321bis) and mail
 * transfer agent, built like FtpServer in parley-ftp and the POP3 and IMAP
 * servers: an {@link SmtpRequestProcessor} runs each session, with one command
 * class per SMTP command from {@link SmtpCommandFactory}.
 * <p>
 * Accepted mail goes into a persistent {@link MailQueue} under the maildrop root
 * (shared with POP3 and IMAP). Mail for the local domains is delivered to the
 * users' INBOXes; other mail is relayed to the domain's MX hosts (or a smart
 * host), but only for authenticated users or trusted networks.
 * <p>
 * One SmtpServer listens on one port, and is written as if it were the only server: it reads only
 * its own settings, under its prefix ({@value #SMTP_PREFIX}, {@value #SUBMISSION_PREFIX} or
 * {@value #SUBMISSIONS_PREFIX}), from its configuration (the system
 * properties for a server made by code). Whether it is a relay or a submission server comes from how
 * it is made ({@link #SmtpServer(int, String, boolean, boolean)}, {@link #submissionServer(boolean)}).
 * There is no relay with implicit TLS: RFC 8314's implicit TLS is submission's, and the relay is
 * SMTP with STARTTLS.
 * <p>
 * Its own settings are about its port: {@code hostname} (required: the greeting and Received
 * headers), {@code requireTls}, {@code relayNetworks}, {@code maxMessageSize}, {@code maxRecipients},
 * {@code timeout}, {@code maxHops}, the checks of incoming mail ({@code dkim.verify},
 * {@code spf.check}, {@code spf.rejectFail}, {@code dmarc.check}, {@code dmarc.enforce},
 * {@code dmarc.publicSuffixList}, {@code arc.verify}), the checks of the client before any mail
 * ({@code dnsbl.zones}, {@code rdns.require}, {@code helo.check}, {@code pregreet.delay},
 * {@code rate.connectionsPerMinute}, {@code rate.maxConcurrent}, {@code rate.messagesPerMinute},
 * {@code rate.recipientsPerMinute}, {@code checks.logOnly}: see {@link ConnectionChecks}; all off except the
 * limits of a logged-in user ({@code rate.userMessagesPerMinute}, {@code rate.userRecipientsPerMinute},
 * {@code rate.userMessagesPerDay}, {@code rate.userRecipientsPerDay}), which have defaults
 * by default, and skipped for clients that may relay) and where its queue is ({@value #QUEUE},
 * default {@value #QUEUE_DIRECTORY} under the maildrop root).
 * <p>
 * The queue is a shared asset and carries its own settings ({@link MailQueue#SETTINGS_FILE} in its
 * directory): how its mail is delivered, read by every server that uses it. A queue without them
 * isn't used, and the server doesn't start. Servers given the same queue share it through the
 * store's locks (in one JVM or several), so the store's sharing must allow them.
 */
public class SmtpServer extends AbstractMailServer implements SMTP {


	public static final String SMTP_NAME = "JSmtp";
	/** The prefix of the properties of an SMTP relay server (port 25). */
	public static final String SMTP_PREFIX = "parley.mail.smtp";
	/** The prefix of the properties of a submission server (RFC 6409, port 587). */
	public static final String SUBMISSION_PREFIX = "parley.mail.submission";
	/** The prefix of the properties of a submission server with implicit TLS (RFC 8314, port 465). */
	public static final String SUBMISSIONS_PREFIX = "parley.mail.submissions";
	/** A settings file for the servers' configuration (the file its main reads, or a launcher's). */
	public static final String CONFIG_PROP = SMTP_PREFIX + ".configFile";
	/** The maildrop root, shared with POP3 and IMAP. */
	public static final String ROOT_PROP = MAIL_ROOT_PROP;
	/** The default queue: a directory of this name under the maildrop root */
	public static final String QUEUE_DIRECTORY = ".smtp-queue";
	/** Server setting (after its prefix): its queue, a directory under the maildrop root (default {@value #QUEUE_DIRECTORY}) */
	public static final String QUEUE = "queue";
	/** Where DMARC aggregate report data waits to be sent, under the maildrop root. */
	public static final String DMARC_REPORT_DIRECTORY = ".dmarc-reports";
	public static final long DEFAULT_MAX_MESSAGE_SIZE = 50L * 1024 * 1024;

	private volatile String hostname;
	private volatile boolean submission;
	private volatile long maxMessageSize = DEFAULT_MAX_MESSAGE_SIZE;
	private volatile int maxRecipients = 100;
	private volatile int timeout = 5 * 60 * 1000;
	private volatile int maxHops = 100;
	/** The most messages (MAIL commands) a logged-in user may send in a minute; 0: no limit. */
	public static final String PROPERTY_RATE_USER_MESSAGES_PER_MINUTE = "rate.userMessagesPerMinute";
	/** The most recipients (RCPT commands) a logged-in user may name in a minute; 0: no limit. */
	public static final String PROPERTY_RATE_USER_RECIPIENTS_PER_MINUTE = "rate.userRecipientsPerMinute";
	/** The most messages a logged-in user may send in 24 hours; 0: no limit. */
	public static final String PROPERTY_RATE_USER_MESSAGES_PER_DAY = "rate.userMessagesPerDay";
	/** The most recipients a logged-in user may name in 24 hours; 0: no limit. */
	public static final String PROPERTY_RATE_USER_RECIPIENTS_PER_DAY = "rate.userRecipientsPerDay";

	private final ConnectionChecks connectionChecks = new ConnectionChecks();
	private final us.bringardner.parley.smtp.spam.Spam spam = new us.bringardner.parley.smtp.spam.Spam();
	/** this server's queue: a directory under the maildrop root */
	private volatile String queueLocation = QUEUE_DIRECTORY;
	//  Replaced (not changed) when a network is added, so isRelayAllowed needs no lock
	private volatile AddressMatcher relayNetworks = AddressMatcher.NONE;

	private final DeliveryConfig deliveryConfig = new DeliveryConfig();
	private MailQueue queue;
	private boolean ownsQueue;
	/** the history of the queue this server made, or null */
	private QueueHistory queueHistory;
	private boolean queueStarted;

	/**
	 * A relay (port 25's server).
	 *
	 * @param secure must be false: there is no relay with implicit TLS
	 *               ({@link #submissionServer(boolean)} makes one with it)
	 * @throws IllegalArgumentException when secure is true
	 */
	public SmtpServer(int port, String name, boolean secure) {
		this(port, name, secure, false);
	}

	/**
	 * @param secure     implicit TLS, only for a submission server (RFC 8314)
	 * @param submission a submission server (RFC 6409: AUTH required), reading its settings with
	 *                   {@value #SUBMISSION_PREFIX} ({@value #SUBMISSIONS_PREFIX} with implicit TLS)
	 * @throws IllegalArgumentException for a relay with implicit TLS
	 */
	public SmtpServer(int port, String name, boolean secure, boolean submission) {
		super(port, name, prefixOf(secure, submission), secure);
		this.submission = submission;
		initMe();
	}

	/** The prefix of a server's settings */
	static String prefixOf(boolean secure, boolean submission) {
		if (submission) {
			return secure ? SUBMISSIONS_PREFIX : SUBMISSION_PREFIX;
		}
		if (secure) {
			throw new IllegalArgumentException(NO_IMPLICIT_TLS_RELAY);
		}
		return SMTP_PREFIX;
	}

	static final String NO_IMPLICIT_TLS_RELAY = "There is no SMTP relay with implicit TLS; implicit TLS is for a submission server (submissionServer(true))";

	@Override
	protected String getSettingsFileName() {
		return "parley-smtp.properties";
	}

	@Override
	protected String getSettingsFileProperty() {
		return CONFIG_PROP;
	}

	@Override
	protected String getRootProperty() {
		return ROOT_PROP;
	}

	public SmtpServer() {
		this(SMTP_PORT, SMTP_NAME, false);
	}

	/** A submission server (RFC 6409): port 587, or 465 with implicit TLS (RFC 8314). */
	public static SmtpServer submissionServer(boolean implicitTls) {
		return new SmtpServer(implicitTls ? SUBMISSIONS_PORT : SUBMISSION_PORT, SMTP_NAME, implicitTls, true);
	}

	/**
	 * Run the relay (parley.mail.smtp.port, default 25), submission (parley.mail.submission.port,
	 * default 587) and submission with implicit TLS (which needs a TLS key store)
	 * (parley.mail.submissions.port, default 465) in this process until it is stopped, with
	 * parley-net's ServerMain.run: the settings are parley-smtp.properties in the settings folder (or
	 * the file parley.mail.smtp.configFile names) and the command line, read as system properties,
	 * each server under its prefix. Each server's store is the JMX bean
	 * us.bringardner.parley:type=MailStore,name=<its id> while it runs (MailServerMain).
	 */
	public static void main(String[] args) throws Exception {
		ServerMain.run("SmtpServer", args, () -> {
			java.util.List<ServerMain.Service> ret = new java.util.ArrayList<>();
			{
				int p = SMTP_PORT;
				ret.add(us.bringardner.parley.mail.server.MailServerMain.service(new SmtpServer(p, SMTP_NAME, false, false), "SMTP server", "smtp"));
			}
			{
				int p = SUBMISSION_PORT;
				ret.add(us.bringardner.parley.mail.server.MailServerMain.service(new SmtpServer(p, SMTP_NAME, false, true), "Submission server", "submission"));
			}
			int p = SUBMISSIONS_PORT;
			ret.add(us.bringardner.parley.mail.server.MailServerMain.service(new SmtpServer(p, SMTP_NAME, true, true), "Submission server (implicit TLS)", "submissions"));
			return ret;
		});
	}



	private void initMe() {
		setName("SmtpServer");
		setProcessorFactory(new IProcessorFactory() {
			@Override
			public IProcessor getProcessor() {
				SmtpRequestProcessor ret = new SmtpRequestProcessor();
				return ret;
			}
		});

		shareSmtpSettings();
		readServerSettings();

		if (getUserRegistry() == null) {
			logInfo("No user registry is configured for " + getName() + "; no one can log in and no local users exist");
		}
	}

	// ------------------------------------------------------------------ settings

	/** A setting of this server (after its prefix), or null */
	private String setting(String name) {
		String v = getProperty(propertyName(name));
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/**
	 * A setting the SMTP servers share (after this server's prefix, then {@value #SMTP_PREFIX}), or null. A
	 * submission server's own value wins; without one it takes the relay's.
	 */
	private String inheritedSetting(String name) {
		String v = getInheritedProperty(name);
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/** The submission servers fall back to the relay's settings that are shared. */
	private void shareSmtpSettings() {
		String prefix = getPropertyPrefix();
		if (!SMTP_PREFIX.equals(prefix)) {
			setPropertyPrefixes(prefix, SMTP_PREFIX);
		}
	}

	private boolean setting(String name, boolean defaultValue) {
		String v = setting(name);
		return v == null ? defaultValue : Boolean.parseBoolean(v);
	}

	private long setting(String name, long defaultValue) {
		String v = setting(name);
		return v == null ? defaultValue : Long.parseLong(v);
	}

	private int setting(String name, int defaultValue) {
		String v = setting(name);
		return v == null ? defaultValue : Integer.parseInt(v);
	}

	/** A duration setting of this server ({@code 30s}, {@code 5m}; a bare number is ms), in ms */
	private long durationSetting(String name, long defaultMillis) {
		return getDuration(propertyName(name), defaultMillis);
	}

	/**
	 * Read this server's own settings (about its port), under its prefix: again when the prefix
	 * changes ({@link #setSubmission(boolean)}).
	 */
	@Override
	protected void settingsRead(boolean fromFile) throws IOException {
		super.settingsRead(fromFile);
		if (fromFile) {
			readServerSettings(); // the file the start has just read
		}
	}

	private void readServerSettings() {
		setRequireTls(setting("requireTls", false));
		hostname = inheritedSetting("hostname"); // required: start() says so
		maxMessageSize = setting("maxMessageSize", DEFAULT_MAX_MESSAGE_SIZE);
		maxRecipients = setting("maxRecipients", 100);
		timeout = us.bringardner.parley.core.util.Durations.toIntMillis(durationSetting("timeout", 5 * 60 * 1000));
		// the session loop closes a session idle for this long (AbstractCommandProcessor.isIdleTooLong)
		setMaxIdleConnection(timeout);
		maxHops = setting("maxHops", 100);
		String networks = setting("relayNetworks");
		relayNetworks = networks == null ? AddressMatcher.NONE : AddressMatcher.parse(networks);
		String q = setting(QUEUE);
		queueLocation = q == null ? QUEUE_DIRECTORY : q;

		// the checks of incoming mail
		DeliveryConfig c = deliveryConfig;
		c.getDkim().setVerify(setting("dkim.verify", true));
		Spf spf = c.getSpf();
		spf.setCheck(setting("spf.check", true));
		spf.setRejectFail(setting("spf.rejectFail", false));
		Dmarc dmarc = c.getDmarc();
		dmarc.setCheck(setting("dmarc.check", true));
		dmarc.setEnforce(setting("dmarc.enforce", false));
		String psl = setting("dmarc.publicSuffixList");
		if (psl != null) {
			try {
				dmarc.setPublicSuffixList(PublicSuffixList.load(getFileSourceFactory().resolve(psl)));
			} catch (IOException e) {
				logError("Can't read the public suffix list " + FileSourceFactory.safe(psl) + "; using the included copy", e);
			}
		}
		c.getArc().setVerify(setting("arc.verify", true));

		// the checks of the client
		String zones = setting("dnsbl.zones");
		connectionChecks.getDnsbl().setZones(zones == null ? new ArrayList<>() : java.util.Arrays.asList(zones.split("[,\\s]+")));
		connectionChecks.setLogOnly(setting("checks.logOnly", false));
		connectionChecks.setRequireReverseDns(setting("rdns.require", false));
		connectionChecks.setCheckHelo(setting("helo.check", false));
		connectionChecks.setPregreetMillis(durationSetting("pregreet.delay", 0L));
		connectionChecks.setMaxConnectionsPerMinute(setting("rate.connectionsPerMinute", 0));
		connectionChecks.setMaxConcurrentPerAddress(setting("rate.maxConcurrent", 0));
		connectionChecks.setMaxMessagesPerMinute(setting("rate.messagesPerMinute", 0));
		connectionChecks.setMaxRecipientsPerMinute(setting("rate.recipientsPerMinute", 0));
		connectionChecks.setMaxUserMessagesPerMinute(
				setting(PROPERTY_RATE_USER_MESSAGES_PER_MINUTE, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_MINUTE));
		connectionChecks.setMaxUserRecipientsPerMinute(
				setting(PROPERTY_RATE_USER_RECIPIENTS_PER_MINUTE, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_MINUTE));
		connectionChecks.setMaxUserMessagesPerDay(
				setting(PROPERTY_RATE_USER_MESSAGES_PER_DAY, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_DAY));
		connectionChecks.setMaxUserRecipientsPerDay(
				setting(PROPERTY_RATE_USER_RECIPIENTS_PER_DAY, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_DAY));

		// the spam provider (spam.*): the provider and its settings are this server's, the per-domain overrides the queue's
		spam.setLog((m, e) -> {
			if (e == null) {
				logInfo(m);
			} else {
				logError(m, e);
			}
		});
		try {
			spam.configure(n -> setting("spam." + n));
		} catch (RuntimeException e) {
			logError("Wrong spam settings (" + propertyName("spam.*") + "): " + e.getMessage() + "; spam checking keeps its earlier settings", e);
		}
	}

	/** SMTP's id for its own credential settings, {@code parley.credentials.smtp.*} */
	public static final String CREDENTIALS_ID = "smtp";

	/** The queue's 1.x / earlier 2.0.0 names, and what they are now (a warning names the new one) */
	private static final java.util.Map<String, String> RENAMED_QUEUE_SETTINGS;
	static {
		java.util.Map<String, String> m = new java.util.LinkedHashMap<>();
		m.put("relayHost", "smartHost (and smartHost.port)");
		m.put("relayUser", "smartHost.user");
		m.put("relayPassword", "smartHost.password");
		m.put("relayAuth", "smartHost.auth");
		m.put("relayTls", "smartHost.tls");
		m.put("maxAgeHours", "maxAge, a duration (5d)");
		m.put("delayWarningHours", "delayWarning, a duration (4h)");
		m.put("dmarc.reportIntervalHours", "dmarc.reportInterval, a duration (24h)");
		RENAMED_QUEUE_SETTINGS = java.util.Collections.unmodifiableMap(m);
	}

	/** Queue settings the user registry took over, and where each one is now */
	private static final java.util.Map<String, String> OLD_QUEUE_SETTING_NOW;
	static {
		java.util.Map<String, String> m = new java.util.LinkedHashMap<>();
		m.put("aliases", "an alias is an attribute of the users and groups that have it (alias.NAME=true), and a user's forward attribute forwards");
		m.put("dkim.keys", "a domain's key is its dkim.selector and dkim.key attributes in the user registry");
		m.put("dkim.shared", "the shared key is the primary domain's (the domain with the primary attribute)");
		OLD_QUEUE_SETTING_NOW = java.util.Collections.unmodifiableMap(m);
	}

	/** A queue setting, or null */
	private static String queueSetting(java.util.Properties q, String name) {
		String v = q.getProperty(name);
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/**
	 * Use the queue's own settings ({@link MailQueue#SETTINGS_FILE}): how its mail is delivered.
	 * Every server that uses the queue reads the same ones.
	 *
	 * @throws IOException if a required one is wrong, or the registry can't list the domains
	 */
	private void useQueueSettings(java.util.Properties q, FileSource queueDir) throws IOException {
		String where = " (" + queueDir.getAbsolutePath() + "/" + MailQueue.SETTINGS_FILE + ")";
		checkQueueSettings(q, where); // before anything is changed: a refused queue leaves nothing behind
		try {
			applyQueueSettings(q, where);
		} catch (RuntimeException e) {
			throw new IOException("Wrong mail queue settings" + where + ": " + e.getMessage(), e);
		}
	}

	/** The queue's settings that must be there, or be right, before any is used */
	private void checkQueueSettings(java.util.Properties q, String where) throws IOException {
		if (queueSetting(q, "hostname") != null) {
			// the queue is shared by every machine that uses the store, so one name there can't be each machine's own
			logWarn("The mail queue's hostname" + where + " is no longer read: this server's own " + propertyName("hostname")
					+ " is the name it gives in HELO, bounces and reports. Remove it.");
		}
		for (String old : new String[] { "aliases", "dkim.keys", "dkim.shared" }) {
			if (queueSetting(q, old) != null) {
				logWarn("The mail queue's " + old + where + " is no longer read: " + OLD_QUEUE_SETTING_NOW.get(old) + ". Remove it.");
			}
		}
		if (queueSetting(q, "domains") != null) {
			// the domains are principals in the user registry now (they are not kept in the queue's settings)
			logWarn("The mail queue's domains" + where + " are no longer read: the local domains are the domains in the user registry. Remove it.");
		}
		String pw = queueSetting(q, "smartHost.password");
		if (pw != null && !us.bringardner.parley.files.credentials.CredentialRef.isReference(pw)) {
			throw new IOException("The mail queue's smartHost.password must name where the password is kept (@keychain:..., @file:..., @env:...), not hold it"
					+ where);
		}
		String smartHost = queueSetting(q, "smartHost");
		if (smartHost != null && smartHost.matches("[^:\\[\\]]+:\\d+")) {
			throw new IOException("The mail queue's smartHost is the host only (" + smartHost + "): put the port in smartHost.port" + where);
		}
		for (java.util.Map.Entry<String, String> e : RENAMED_QUEUE_SETTINGS.entrySet()) {
			if (queueSetting(q, e.getKey()) != null) {
				logError("The mail queue's " + e.getKey() + where + " is no longer read: it is " + e.getValue() + " in 2.0.0");
			}
		}
		DmarcReporter reporter = deliveryConfig.getDmarc().getReporter();
		String agg = queueSetting(q, "dmarc.aggregateReports");
		String fail = queueSetting(q, "dmarc.failureReports");
		boolean reports = (agg != null ? Boolean.parseBoolean(agg) : reporter.isAggregate()) || (fail != null ? Boolean.parseBoolean(fail) : reporter.isFailure());
		String org = queueSetting(q, "dmarc.reportOrgName");
		String email = queueSetting(q, "dmarc.reportEmail");
		// no default from another setting: reports say who sends them only when told
		boolean noOrg = org == null && (reporter.getOrgName() == null || reporter.getOrgName().isEmpty() || "localhost".equals(reporter.getOrgName()));
		boolean noEmail = email == null && (reporter.getEmail() == null || reporter.getEmail().endsWith("@localhost"));
		if (reports && (noOrg || noEmail)) {
			throw new IOException("DMARC reports need dmarc.reportOrgName and dmarc.reportEmail" + where);
		}
	}

	/**
	 * The cache of the forwarders' answers (stub mode). This server's own setting wins over the queue's, so each
	 * server can have a cache or not, and the servers that name the same {@code dnsCache.share} (with the same DNS
	 * servers) use one cache.
	 * <ul>
	 * <li>{@code dnsCache.maxEntries}: the size; 0 is no cache. Default: parley-dns's default size.</li>
	 * <li>{@code dnsCache.share}: a name; the servers with the same name share a cache. Without one this
	 * server's cache is its own.</li>
	 * </ul>
	 */
	/** A setting of this server, else the queue's, else null */
	private String serverOrQueueSetting(java.util.Properties q, String name) {
		String v = inheritedSetting(name);
		return v != null ? v : queueSetting(q, name);
	}

	/** A duration setting (30s, 5m; a bare number is ms), or the default when it is missing or not a duration */
	private long durationOr(java.util.Properties q, String name, long defaultMillis) {
		String v = serverOrQueueSetting(q, name);
		if (v == null) {
			return defaultMillis;
		}
		try {
			return us.bringardner.parley.core.util.Durations.parse(v);
		} catch (RuntimeException e) {
			logWarn(name + " '" + v + "' is not a duration; using " + us.bringardner.parley.core.util.Durations.format(defaultMillis));
			return defaultMillis;
		}
	}

	/**
	 * The cache of the JDK resolver's MX answers. This server's own setting wins over the queue's, so each server can
	 * have a cache or not, and the servers that name the same {@code mxCache.share} use one cache.
	 * <ul>
	 * <li>{@code mxCache.maxEntries}: the number of domains kept; 0 is no cache (default 10,000).</li>
	 * <li>{@code mxCache.expireAfter}: how long a domain's MX records are kept (default 5 minutes; the JDK's DNS
	 * provider doesn't give the records' own lifetimes).</li>
	 * <li>{@code mxCache.notFoundExpireAfter}: how long a domain that doesn't exist is kept (default 1 minute).</li>
	 * <li>{@code mxCache.share}: a name; the servers with the same name share a cache. Without one this server's cache
	 * is its own.</li>
	 * </ul>
	 */
	void setUpMxCache(DnsMxResolver r, java.util.Properties q) {
		int size = 10000;
		String max = serverOrQueueSetting(q, "mxCache.maxEntries");
		if (max != null) {
			try {
				size = Integer.parseInt(max);
			} catch (NumberFormatException e) {
				logWarn("mxCache.maxEntries '" + max + "' is not a number; using " + size);
			}
		}
		long found = durationOr(q, "mxCache.expireAfter", DnsMxResolver.DEFAULT_EXPIRE_AFTER_MILLIS);
		long notFound = durationOr(q, "mxCache.notFoundExpireAfter", DnsMxResolver.DEFAULT_NOT_FOUND_EXPIRE_AFTER_MILLIS);
		String share = serverOrQueueSetting(q, "mxCache.share");
		if (share == null) {
			r.setCache(size, found, notFound);
		} else {
			r.useSharedCache(share, size, found, notFound);
		}
	}

	void setUpDnsCache(ParleyDnsMxResolver r, java.util.Properties q) {
		String max = inheritedSetting("dnsCache.maxEntries");
		if (max == null) {
			max = queueSetting(q, "dnsCache.maxEntries");
		}
		int size = us.bringardner.parley.dns.resolve.Cache.getDefaultMaxEntries();
		if (max != null) {
			try {
				size = Integer.parseInt(max);
			} catch (NumberFormatException e) {
				logWarn("dnsCache.maxEntries '" + max + "' is not a number; using " + size);
			}
		}
		if (size <= 0) {
			r.setCache(null);
			return;
		}
		String share = inheritedSetting("dnsCache.share");
		if (share == null) {
			share = queueSetting(q, "dnsCache.share");
		}
		if (share == null) {
			r.setCache(new us.bringardner.parley.dns.resolve.Cache(size));
		} else {
			r.useSharedCache(share, size);
		}
	}

	private void applyQueueSettings(java.util.Properties q, String where) throws IOException {
		DeliveryConfig c = deliveryConfig;
		String host = hostname; // this server's own name (it is required to start); the queue's is not read
		if (host != null) {
			c.setHostname(host);
		}
		for (String d : registryDomains()) {
			c.addLocalDomain(d);
		}
		String tmp = queueSetting(q, "postmaster");
		if (tmp != null) {
			c.setPostmaster(tmp);
		}
		tmp = queueSetting(q, "smartHost");
		if (tmp != null) {
			c.setRelayHost(tmp);
			String port = queueSetting(q, "smartHost.port");
			if (port != null) {
				c.setRelayPort(Integer.parseInt(port));
			}
		}
		c.setRelayUser(queueSetting(q, "smartHost.user"));
		tmp = queueSetting(q, "smartHost.password");
		if (tmp != null) {
			// a secret: the settings name where it is kept (@keychain:..., @file:..., @env:...), never the password;
			// resolved as SMTP's (parley.credentials.smtp.*)
			char[] secret = us.bringardner.parley.files.credentials.Credentials.secret(tmp,
					new us.bringardner.parley.files.credentials.CredentialRequest(CREDENTIALS_ID, "smartHost.password",
							c.getRelayHost(), c.getRelayUser()));
			c.setRelayPassword(new String(secret));
			java.util.Arrays.fill(secret, '\0');
		}
		tmp = queueSetting(q, "smartHost.auth");
		if (tmp != null) {
			c.setRelayAuthMechanisms(java.util.Arrays.asList(tmp.split("\\s*,\\s*")));
		}
		tmp = queueSetting(q, "smartHost.tls");
		if (tmp != null) {
			c.setRelayTlsMode(DeliveryConfig.TlsMode.valueOf(tmp.toUpperCase(Locale.ROOT)));
		}
		c.setSpamDomains(us.bringardner.parley.smtp.spam.Spam.parseDomains(queueSetting(q, "spam.domains") == null ? "" : queueSetting(q, "spam.domains")));
		tmp = queueSetting(q, "tls");
		if (tmp != null) {
			c.setTlsMode(DeliveryConfig.TlsMode.valueOf(tmp.toUpperCase(Locale.ROOT)));
		}
		tmp = queueSetting(q, "remotePort");
		if (tmp != null) {
			c.setRemotePort(Integer.parseInt(tmp));
		}
		tmp = q.getProperty("resolver", "").trim().toLowerCase(Locale.ROOT);
		try {
			switch (tmp) {
			case "parley-dns":
			case "bjldns": { // older name, still accepted
				String list = queueSetting(q, "dnsServers");
				// forwarders if they are given, else parley-dns resolves from the root servers
				ParleyDnsMxResolver r = list == null ? ParleyDnsMxResolver.iterative() : new ParleyDnsMxResolver(ParleyDnsMxResolver.parseServers(list));
				r.setPreferIpv6(Boolean.parseBoolean(q.getProperty("preferIpv6", "false").trim()));
				if (list != null) {
					setUpDnsCache(r, q);
				}
				c.setResolver(r);
				break;
			}
			case "parley-dns-iterative":
			case "bjldns-iterative": // older name, still accepted
				c.setResolver(ParleyDnsMxResolver.iterative());
				break;
			case "jdk":
			case "": // not set: the resolver as it is (the JDK's, or one set by code)
				break;
			default:
				logInfo("Unknown resolver '" + tmp + "'" + where + "; using the JDK resolver");
			}
		} catch (IOException | RuntimeException e) {
			logError("Can't set up the " + tmp + " resolver; using the JDK resolver", e);
		}
		if (c.getResolver() instanceof DnsMxResolver) {
			setUpMxCache((DnsMxResolver) c.getResolver(), q);
		}
		if (c.getResolver() instanceof ParleyDnsMxResolver) {
			// the same DNS servers as for MX lookups, for the checks of incoming mail too
			ParleyDnsMxResolver r = (ParleyDnsMxResolver) c.getResolver();
			c.getDkim().setLookup(r::txt);
			c.getSpf().setDns(r::records);
			c.getDmarc().setDns(r::txt);
		}
		try {
			// added to any a program gave
			List<DkimSigner> signers = registryDkimSigners(queueSetting(q, "dkim.headers"));
			for (DkimSigner signer : signers) {
				c.getDkim().addSigner(signer);
			}
			String shared = sharedDkimDomain(signers);
			if (shared != null) {
				c.getDkim().setShared(shared);
			}
		} catch (IOException | GeneralSecurityException | RuntimeException e) {
			logError("Can't load the DKIM keys of the domains; mail is sent unsigned", e);
		}
		Arc arc = c.getArc();
		tmp = queueSetting(q, "arc.seal");
		if (tmp != null) {
			arc.setSeal(Boolean.parseBoolean(tmp));
		}
		tmp = queueSetting(q, "arc.domain");
		if (tmp != null) {
			arc.setDomain(tmp);
		}
		tmp = queueSetting(q, "arc.trustedSealers");
		if (tmp != null) {
			arc.addTrustedSealers(tmp);
		}
		DmarcReporter reporter = c.getDmarc().getReporter();
		tmp = queueSetting(q, "dmarc.aggregateReports");
		if (tmp != null) {
			reporter.setAggregate(Boolean.parseBoolean(tmp));
		}
		tmp = queueSetting(q, "dmarc.failureReports");
		if (tmp != null) {
			reporter.setFailure(Boolean.parseBoolean(tmp));
		}
		if (host != null) {
			reporter.setHostname(host);
		}
		String org = queueSetting(q, "dmarc.reportOrgName");
		String email = queueSetting(q, "dmarc.reportEmail");
		if (org != null) {
			reporter.setOrgName(org);
		}
		if (email != null) {
			reporter.setEmail(email);
		}
		tmp = queueSetting(q, "dmarc.reportInterval");
		if (tmp != null) {
			reporter.setIntervalMillis(queueDuration("dmarc.reportInterval", tmp));
		}
		tmp = queueSetting(q, "dmarc.maxFailureReportsPerHour");
		if (tmp != null) {
			reporter.setMaxFailurePerHour(Integer.parseInt(tmp));
		}
		tmp = queueSetting(q, "workers");
		if (tmp != null) {
			c.setWorkers(Integer.parseInt(tmp));
		}
		tmp = queueSetting(q, "retry");
		if (tmp != null) {
			long[] schedule;
			try {
				schedule = us.bringardner.parley.core.util.Durations.parseList(tmp);
			} catch (IllegalArgumentException e) {
				throw new IllegalArgumentException("retry=" + tmp + ": " + e.getMessage(), e);
			}
			for (long r : schedule) {
				if (r < 1000) {
					// 1.x's retry was in minutes; a bare number is ms now
					logError("The mail queue's retry=" + tmp + where + " has a wait under a second: a number without a unit is ms (1m,5m,15m)");
					break;
				}
			}
			c.setRetrySchedule(schedule);
		}
		tmp = queueSetting(q, "maxAge");
		if (tmp != null) {
			c.setMaxAge(queueDuration("maxAge", tmp));
		}
		tmp = queueSetting(q, "delayWarning");
		if (tmp != null) {
			c.setDelayWarning(queueDuration("delayWarning", tmp));
		}
	}

	/** A duration in the queue's settings ({@code 5d}, {@code 4h}; a bare number is ms) */
	private static long queueDuration(String name, String value) {
		try {
			return us.bringardner.parley.core.util.Durations.parse(value);
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(name + "=" + value + ": " + e.getMessage(), e);
		}
	}

	/**
	 * The local domains: the names of the domains in the user registry ({@link UserRegistry#findDomains()}).
	 *
	 * @throws IOException if the registry can't say right now
	 */
	private List<String> registryDomains() throws IOException {
		List<String> ret = new ArrayList<>();
		for (us.bringardner.parley.iam.ParleyPrincipal d : registryDomainPrincipals()) {
			String name = d.getName().trim();
			if (!name.isEmpty()) {
				ret.add(name);
			}
		}
		return ret;
	}

	/** The domains of the user registry */
	private java.util.Set<us.bringardner.parley.iam.ParleyPrincipal> registryDomainPrincipals() throws IOException {
		UserRegistry registry = getUserRegistry();
		if (registry == null) {
			logWarn("This server has no user registry, so it has no local domains");
			return java.util.Collections.emptySet();
		}
		registry.refresh(); // the admin has just changed the registry; a file registry reads it again only now and then
		return registry.findDomains();
	}

	/** A domain's DKIM selector (an attribute of the domain) */
	public static final String DKIM_SELECTOR = "dkim.selector";
	/** A domain's DKIM private key: a file, as a path or a filesource: URL (an attribute of the domain) */
	public static final String DKIM_KEY = "dkim.key";
	/** The attribute of the primary domain: {@code true}; its key is the shared one */
	public static final String PRIMARY = "primary";

	/**
	 * The signers of the domains that have a key (dkim.selector and dkim.key); nothing is used until every key is read.
	 *
	 * @param headers the queue's dkim.headers, or null
	 */
	private List<DkimSigner> registryDkimSigners(String headers) throws IOException, GeneralSecurityException {
		List<DkimSigner> ret = new ArrayList<>();
		for (us.bringardner.parley.iam.ParleyPrincipal d : registryDomainPrincipals()) {
			Object selector = d.getAttribute(DKIM_SELECTOR);
			Object key = d.getAttribute(DKIM_KEY);
			if (selector == null || key == null) {
				continue;
			}
			DkimSigner signer = new DkimSigner(d.getName().trim().toLowerCase(Locale.ROOT), selector.toString().trim(),
					us.bringardner.parley.smtp.dkim.DkimKeys.privateKey(getFileSourceFactory().resolve(key.toString().trim())));
			if (headers != null && !headers.trim().isEmpty()) {
				signer.setHeaders(java.util.Arrays.asList(headers.trim().split("\\s*[,:]\\s*")));
			}
			ret.add(signer);
		}
		return ret;
	}

	/** The primary domain when it has a key, else null: a domain without a key of its own signs with the primary's */
	private String sharedDkimDomain(List<DkimSigner> signers) throws IOException {
		for (us.bringardner.parley.iam.ParleyPrincipal d : registryDomainPrincipals()) {
			if ("true".equalsIgnoreCase(String.valueOf(d.getAttribute(PRIMARY)))) {
				String name = d.getName().trim().toLowerCase(Locale.ROOT);
				for (DkimSigner s : signers) {
					if (s.getDomain().equals(name)) {
						return name;
					}
				}
			}
		}
		return null;
	}

	/**
	 * Read the domains and their DKIM keys from the user registry, and the spam settings, again ({@link MailQueue#reload()}) and use
	 * them at once; a mail being received or delivered sees the old ones or the new ones. Every one is
	 * read before any is used, so nothing changes when one can't be read.
	 */
	private String reloadQueueSettings(FileSource dir) throws IOException {
		String where = " (" + dir.getAbsolutePath() + "/" + MailQueue.SETTINGS_FILE + ")";
		java.util.Properties q = MailQueue.readSettings(dir);
		List<String> domainList = registryDomains();
		List<DkimSigner> signers;
		try {
			signers = registryDkimSigners(queueSetting(q, "dkim.headers"));
		} catch (IOException | GeneralSecurityException | RuntimeException e) {
			throw new IOException("Can't load the DKIM keys of the domains: " + e.getMessage(), e);
		}
		String shared = sharedDkimDomain(signers);
		List<String> signed = new ArrayList<>();
		for (DkimSigner s : signers) {
			signed.add(s.getDomain());
		}
		java.util.Map<String, String> spamDomains;
		try {
			spamDomains = us.bringardner.parley.smtp.spam.Spam.parseDomains(queueSetting(q, "spam.domains") == null ? "" : queueSetting(q, "spam.domains")); // wrong settings change nothing
		} catch (RuntimeException e) {
			throw new IOException("Wrong spam settings" + where + ": " + e.getMessage(), e);
		}
		DeliveryConfig c = getQueue().getConfig();
		// the keys before the domains: a new domain is local only once they are there
		c.setSpamDomains(spamDomains);
		c.getDkim().setSigners(signers);
		c.getDkim().setShared(shared);
		c.setLocalDomains(domainList);
		String msg = "Mail queue settings read again" + where + ": domains " + c.getLocalDomains() + ", DKIM keys for " + signed + (shared == null ? "" : ", shared key " + shared) + ", spam overrides for " + spamDomains.size() + " domains";
		logInfo(msg);
		return msg;
	}

	/** The queue's directory: {@link #QUEUE} under the maildrop root */
	private FileSource queueDirectory(FileSource root) throws IOException {
		String q = queueLocation.replace('\\', '/');
		FileSource dir = root;
		for (String seg : q.split("/")) {
			if (seg.isEmpty() || seg.equals(".")) {
				continue;
			}
			if (seg.equals("..")) {
				throw new IOException("The queue (" + propertyName(QUEUE) + "=" + queueLocation + ") must be under the maildrop root");
			}
			dir = dir.getChild(seg);
		}
		if (dir == root) {
			throw new IOException("The queue (" + propertyName(QUEUE) + ") can't be the maildrop root itself");
		}
		return dir;
	}

	/** Refuse to start without a hostname (it has no default) */
	@Override
	protected void checkSettings(java.util.List<String> problems) {
		super.checkSettings(problems);
		if (hostname == null) {
			problems.add("The hostname isn't set (" + propertyName("hostname") + ")");
		}
	}

	// ------------------------------------------------------------------ life cycle

	/** The queue starts once the store is claimed (so it never delivers from a store another server owns). */
	@Override
	protected void storeClaimed() throws IOException {
		try {
			startQueue();
		} catch (IOException e) {
			logError("Can't start the mail queue", e);
			throw e;
		}
	}

	private synchronized void startQueue() throws IOException {
		if (queueStarted) {
			return;
		}
		MailQueue q = getQueue();
		if (ownsQueue) {
			// a registry the server made from its provider setting is closed when it stops and made
			// again at the next start: local delivery uses the one in use now
			deliveryConfig.setUserRegistry(getUserRegistry());
		}
		q.start();
		queueStarted = true;
		startDmarcReports();
	}

	/** Start the DMARC reporter (reports are kept in .dmarc-reports under the maildrop root). */
	private void startDmarcReports() {
		Dmarc dmarc = getDeliveryConfig().getDmarc();
		DmarcReporter r = dmarc.getReporter();
		if (!r.isAggregate() && !r.isFailure()) {
			return;
		}
		try {
			MailQueue q = getQueue();
			r.start(getMaildropRoot().getChild(DMARC_REPORT_DIRECTORY), (from, to, message) -> {
				List<MailAddress> rcpts = new ArrayList<>();
				for (String a : to) {
					rcpts.add(MailAddress.parse(a, true));
				}
				q.enqueue(MailAddress.parse(from, true), rcpts, new java.io.ByteArrayInputStream(message), false);
			}, dmarc.getDns(), dmarc.getPublicSuffixList());
		} catch (IOException | RuntimeException e) {
			logError("Can't start the DMARC reporter", e);
		}
	}

	/** The queue stops after connections and before the store claim is given up. */
	@Override
	protected synchronized void releasingStore() {
		if (queueStarted) {
			queue.stop();
			queueStarted = false;
			if (ownsQueue && queueHistory != null) {
				queueHistory.close();
			}
			if (!queue.isRunning()) {
				// the last server using the queue (a shared queue's other servers still need the reporter)
				getDeliveryConfig().getDmarc().getReporter().stop();
			}
		}
	}

	// ------------------------------------------------------------------ mail

	/** Routing, local domains, aliases and retry settings of the queue this server creates. */
	public DeliveryConfig getDeliveryConfig() {
		return queue != null && !ownsQueue ? queue.getConfig() : deliveryConfig;
	}

	/**
	 * The queue (opened when the server starts, unless one was set), from this server's
	 * {@link #QUEUE} setting and the queue's own settings.
	 *
	 * @throws java.io.UncheckedIOException if the queue has no settings, or they are wrong
	 */
	public synchronized MailQueue getQueue() {
		if (queue == null) {
			try {
				FileSource root = getMaildropRoot();
				FileSource dir = queueDirectory(root);
				java.util.Properties settings = MailQueue.readSettings(dir);
				useQueueSettings(settings, dir);
				deliveryConfig.setMaildropRoot(root);
				deliveryConfig.setUserRegistry(getUserRegistry());
				QueueHistory history = QueueHistory.fromSettings(root, settings);
				MailQueue made = new MailQueue(dir, deliveryConfig);
				made.setReloader(() -> reloadQueueSettings(dir));
				if (history != null) {
					made.addQueueListener(history);
					queueHistory = history;
				}
				queue = made;
			} catch (IOException e) {
				throw new java.io.UncheckedIOException(e);
			}
			ownsQueue = true;
		}
		return queue;
	}

	/**
	 * The history of the queue this server made ({@link QueueHistory#HISTORY_PROP}), or null (none,
	 * or the queue is another server's)
	 */
	public synchronized QueueHistory getQueueHistory() {
		return ownsQueue ? queueHistory : null;
	}

	/** Share another server's queue (e.g. a submission server with the relay server). */
	public synchronized void setQueue(MailQueue queue) {
		this.queue = queue;
		this.ownsQueue = false;
	}

	/**
	 * Send a message from code: it is queued for delivery to {@code to} with the
	 * reverse-path {@code from} (null for {@code <>}).
	 *
	 * @return the queue id
	 */
	public String send(MailAddress from, List<MailAddress> to, Message message) throws IOException {
		FileSource dir = message.getWorkDirectory();
		FileSource tmp = dir.getFileSourceFactory().createTempFile("smtp", ".eml", dir);
		try {
			try (java.io.OutputStream out = new java.io.BufferedOutputStream(tmp.getOutputStream(), 64 * 1024)) {
				message.writeTo(out);
			}
			try (InputStream in = tmp.getInputStream()) {
				QueueEntry e = getQueue().enqueue(from, to, in, message.needsSmtpUtf8());
				return e.getId();
			}
		} finally {
			tmp.delete();
		}
	}

	/** True if the client address may relay without logging in. */
	public boolean isRelayAllowed(InetAddress client) {
		return relayNetworks.matches(client);
	}

	// ------------------------------------------------------------------ settings

	public String getHostname() {
		return hostname;
	}

	/** The name this server gives in its greeting, Received headers, HELO, bounces and reports */
	public void setHostname(String hostname) {
		this.hostname = hostname;
		if (hostname != null) {
			deliveryConfig.setHostname(hostname);
			deliveryConfig.getDmarc().getReporter().setHostname(hostname);
		}
	}

	/**
	 * DKIM settings (shared by the servers that share a queue): add signing
	 * keys with {@code getDkim().addSigner(...)}.
	 */
	public Dkim getDkim() {
		return getDeliveryConfig().getDkim();
	}

	/** ARC settings (shared by the servers that share a queue). */
	public Arc getArc() {
		return getDeliveryConfig().getArc();
	}

	/** DMARC settings (shared by the servers that share a queue). */
	public Dmarc getDmarc() {
		return getDeliveryConfig().getDmarc();
	}

	/** The checks of a client before any mail: block lists, reverse DNS, HELO, pregreet, rates (this port's own). */
	/** The spam provider settings and check of this server. */
	public us.bringardner.parley.smtp.spam.Spam getSpam() {
		return spam;
	}

	public ConnectionChecks getConnectionChecks() {
		return connectionChecks;
	}

	/** SPF settings (shared by the servers that share a queue). */
	public Spf getSpf() {
		return getDeliveryConfig().getSpf();
	}

	/** Add a domain whose mail is delivered locally. */
	public void addLocalDomain(String domain) {
		getDeliveryConfig().addLocalDomain(domain);
	}

	public boolean isLocalDomain(String asciiDomain) {
		return getDeliveryConfig().isLocalDomain(asciiDomain);
	}

	public boolean isSubmission() {
		return submission;
	}

	/**
	 * Make this a submission server (RFC 6409: AUTH is required, and Date and Message-ID are added
	 * if missing), or not. A server made a submission server with this reads its settings again,
	 * with the {@value #SUBMISSION_PREFIX} prefix ({@value #SUBMISSIONS_PREFIX} with implicit TLS)
	 * instead of {@value #SMTP_PREFIX}; making it one when it is made
	 * ({@link #SmtpServer(int, String, boolean, boolean)}) is simpler.
	 *
	 * @throws IllegalArgumentException when a submission server with implicit TLS is made a relay:
	 *                                  there is no relay with implicit TLS
	 */
	public void setSubmission(boolean submission) {
		String prefix = getPropertyPrefix();
		if (!submission && SUBMISSIONS_PREFIX.equals(prefix)) {
			throw new IllegalArgumentException(NO_IMPLICIT_TLS_RELAY);
		}
		this.submission = submission;
		String before = prefix;
		if (submission && SMTP_PREFIX.equals(prefix)) {
			setPropertyPrefix(SUBMISSION_PREFIX);
		} else if (!submission && SUBMISSION_PREFIX.equals(prefix)) {
			setPropertyPrefix(SMTP_PREFIX);
		}
		if (!getPropertyPrefix().equals(before)) {
			shareSmtpSettings();
			readServerSettings(); // the new prefix's own settings
		}
	}

	public long getMaxMessageSize() {
		return maxMessageSize;
	}

	public void setMaxMessageSize(long maxMessageSize) {
		this.maxMessageSize = maxMessageSize;
	}

	public int getMaxRecipients() {
		return maxRecipients;
	}

	public void setMaxRecipients(int maxRecipients) {
		this.maxRecipients = maxRecipients;
	}

	public int getTimeout() {
		return timeout;
	}

	/** Close sessions that send nothing for this long (RFC 5321 section 4.5.3.2.7: at least 5 minutes). */
	public void setTimeout(int timeout) {
		this.timeout = timeout;
		setMaxIdleConnection(timeout);
	}

	/**
	 * Only submission needs a login: mail for local users arrives without one, so the
	 * loginTimeLimit applies only to a submission server.
	 */
	@Override
	protected boolean isLoginRequired() {
		return isSubmission();
	}


	public int getMaxHops() {
		return maxHops;
	}

	/** Reject messages with more Received headers than this (mail loops, RFC 5321 section 6.3). */
	public void setMaxHops(int maxHops) {
		this.maxHops = maxHops;
	}

	/**
	 * Networks (e.g. "127.0.0.1/32", "10.0.0.0/8", "::1/128") that may relay without AUTH. Several may be
	 * given at once, separated by commas or spaces. Only address literals are accepted, never host names.
	 *
	 * @throws IllegalArgumentException for an entry that is not an address or network (a host name,
	 *  or a prefix length that doesn't fit the address, such as /33 or /-1)
	 */
	public synchronized void addRelayNetwork(String cidr) {
		relayNetworks = relayNetworks.and(AddressMatcher.parse(cidr));
	}

	/** The line a client is given when the server refuses its connection: {@value}. */
	public static final String DEFAULT_SERVER_BUSY_MESSAGE = "421 4.7.0 Too busy or too many failed logins from your address, try again later";

	/**
	 * The line for a refused connection (too many connections, or an address banned for failed logins):
	 * the one set, else {@link #DEFAULT_SERVER_BUSY_MESSAGE}, a 421 reply (RFC 5321 3.8, 4.7.0 enhanced status).
	 */
	@Override
	public String getServerBusyMessage() {
		String ret = super.getServerBusyMessage();
		return ret == null ? DEFAULT_SERVER_BUSY_MESSAGE : ret;
	}

}
