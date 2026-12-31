package us.bringardner.parley.smtp.server;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.core.setting.SettingSections;
import us.bringardner.parley.core.setting.SettingType;
import us.bringardner.parley.core.util.AddressMatcher;
import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.mail.Message;
import us.bringardner.parley.mail.server.AbstractMailServer;
import us.bringardner.parley.net.IProcessor;
import us.bringardner.parley.net.IProcessorFactory;
import us.bringardner.parley.net.server.ServerMain;
import us.bringardner.parley.smtp.MailAddress;
import us.bringardner.parley.smtp.SMTP;
import us.bringardner.parley.smtp.abuse.ConnectionChecks;
import java.util.function.Function;
import us.bringardner.parley.dns.DNS;
import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.resolve.Lookup;
import us.bringardner.parley.dns.resolve.LookupResult;
import us.bringardner.parley.smtp.queue.MxResolver;
import us.bringardner.parley.smtp.dkim.Arc;
import us.bringardner.parley.smtp.dkim.Dkim;
import us.bringardner.parley.smtp.dkim.DkimPublication;
import us.bringardner.parley.smtp.dkim.DkimSigner;
import us.bringardner.parley.smtp.dkim.SharedDkimKey;
import us.bringardner.parley.smtp.dmarc.Dmarc;
import us.bringardner.parley.smtp.dmarc.DmarcReporter;
import us.bringardner.parley.smtp.dmarc.PublicSuffixList;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.DnsMxResolver;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.ParleyDnsMxResolver;
import us.bringardner.parley.smtp.queue.QueueEntry;
import us.bringardner.parley.smtp.queue.QueueHistory;
import us.bringardner.parley.smtp.spf.Spf;

/**
 * An SMTP server (RFC 5321, following draft-ietf-emailcore-rfc5321bis) and mail
 * transfer agent, built like FtpServer in parley-ftp and the POP3 and IMAP
 * servers: an {@link SmtpRequestProcessor} runs each session, with one command
 * class per SMTP command from {@link SmtpCommandFactory}.
 * <p>
 * Accepted mail goes into a persistent {@link MailQueue} under the maildrop root
 * (shared with POP3 and IMAP). Mail for the local domains is delivered to the
 * users' INBOXes; other mail is relayed to the domain's MX hosts (or a smart
 * host), but only for clients that may relay: a user logged in with the send permission, or a client in
 * {@code relayNetworks}.
 * <p>
 * One SmtpServer listens on one port, and is written as if it were the only server: it reads only
 * its own settings, under its prefix (the one it is given; {@value #SMTP_PREFIX}, {@value #SUBMISSION_PREFIX}
 * and {@value #SUBMISSIONS_PREFIX} are the names {@link #main} uses), from its configuration (the system
 * properties for a server made by code), and never another server's. There is no role: the port, and
 * whether TLS is implicit, mean nothing to how it treats a client. Every server accepts mail for the local
 * domains from any client; mail for other domains only from a client that may relay (checked when
 * the message content starts, at DATA), and the checks of a client (the block list, {@code helo.check}
 * and {@code rdns.require}) are made then, for a client that may not relay.
 * <p>
 * Its own settings are {@code hostname} (required: the greeting and Received
 * headers), {@code requireTls}, {@code relayNetworks}, {@code maxMessageSize}, {@code maxRecipients},
 * {@code maxIdleTime}, {@code maxHops}, {@code maxNonMailCommands}, the checks of incoming mail ({@code dkim.verify},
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
 * How mail is delivered, signed and reported on ({@code smartHost}, {@code retry}, {@code resolver} ...) is
 * in this server's own settings too; {@link #getSettingDescriptors()} has every one. Servers that use the
 * same queue are each given theirs, and share it through the store's locks (in one JVM or several), so the
 * store's sharing must allow them.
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
	/** The default queue: a directory of this name under the maildrop root */
	public static final String QUEUE_DIRECTORY = ".smtp-queue";
	/** The setting of how often a shared queue is looked at for other servers' messages (a duration) */
	public static final String QUEUE_SYNC_INTERVAL = "queue.syncInterval";
	/** Server setting (after its prefix): its queue, a directory under the maildrop root (default {@value #QUEUE_DIRECTORY}) */
	public static final String QUEUE = "queue";
	/** Where DMARC aggregate report data waits to be sent, under the maildrop root. */
	public static final String DMARC_REPORT_DIRECTORY = ".dmarc-reports";
	public static final long DEFAULT_MAX_MESSAGE_SIZE = 50L * 1024 * 1024;
	/** The most commands that start no mail (NOOP, RSET, VRFY) a connection may send between messages; 0: no limit. */
	public static final int DEFAULT_MAX_NON_MAIL_COMMANDS = 20;
	/** How long a connection may take to start mail or log in: 5 minutes, where the framework's default is 2. */
	public static final int DEFAULT_LOGIN_TIME_LIMIT_MILLIS = 5 * 60 * 1000;

	private volatile boolean requireTlsForLogin = true;
	private volatile String hostname;
	private volatile long maxMessageSize = DEFAULT_MAX_MESSAGE_SIZE;
	private volatile int maxRecipients = 100;
	/** RFC 5321 4.5.3.2.7: a server waits at least this long for the next command */
	private static final long DEFAULT_IDLE_TIME = 5 * 60 * 1000;
	private volatile int maxHops = 100;
	private volatile int maxNonMailCommands = DEFAULT_MAX_NON_MAIL_COMMANDS;
	/** Offer and accept a login only on a connection using TLS; true unless set to false */
	public static final String PROPERTY_REQUIRE_TLS_FOR_LOGIN = "requireTlsForLogin";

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
	 * A server whose settings are under {@value #SMTP_PREFIX}.
	 *
	 * @param secure implicit TLS: TLS from the first byte (RFC 8314)
	 */
	public SmtpServer(int port, String name, boolean secure) {
		this(port, name, secure, SMTP_PREFIX);
	}

	/**
	 * @param secure implicit TLS: TLS from the first byte (RFC 8314)
	 * @param prefix the prefix of this server's settings: its name, as {@value #SMTP_PREFIX},
	 *               {@value #SUBMISSION_PREFIX} and {@value #SUBMISSIONS_PREFIX} are for the servers {@link #main} runs.
	 *               It reads no other server's settings.
	 */
	public SmtpServer(int port, String name, boolean secure, String prefix) {
		super(port, name, prefix, secure);
		initMe();
	}

	@Override
	protected String getSettingsFileName() {
		return "parley-smtp.properties";
	}

	@Override
	protected String getSettingsFileProperty() {
		return CONFIG_PROP;
	}

	public SmtpServer() {
		this(SMTP_PORT, SMTP_NAME, false);
	}

	/**
	 * Run three servers, named smtp (parley.mail.smtp.port, default 25), submission
	 * (parley.mail.submission.port, default 587) and submissions, with implicit TLS (which needs a TLS key store)
	 * (parley.mail.submissions.port, default 465), in this process until it is stopped, with
	 * parley-net's ServerMain.run: the settings are parley-smtp.properties in the settings folder (or
	 * the file parley.mail.smtp.configFile names) and the command line, read as system properties,
	 * each server under its prefix.
	 */
	public static void main(String[] args) throws Exception {
		ServerMain.run("SmtpServer", args, () -> {
			java.util.List<ServerMain.Service> ret = new java.util.ArrayList<>();
			{
				int p = SMTP_PORT;
				ret.add(ServerMain.service(new SmtpServer(p, SMTP_NAME, false, SMTP_PREFIX), "SMTP server"));
			}
			{
				int p = SUBMISSION_PORT;
				ret.add(ServerMain.service(new SmtpServer(p, SMTP_NAME, false, SUBMISSION_PREFIX), "SMTP server (submission port)"));
			}
			int p = SUBMISSIONS_PORT;
			ret.add(ServerMain.service(new SmtpServer(p, SMTP_NAME, true, SUBMISSIONS_PREFIX), "SMTP server (implicit TLS)"));
			return ret;
		});
	}



	@Override
	protected long getDefaultMaxIdleTime() {
		return DEFAULT_IDLE_TIME;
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

		readServerSettings();
	}

	@Override
	protected void warnIfNoAccessControl() {
		if (getUserRegistry() == null) {
			logInfo("No user registry is configured for " + getName() + "; no one can log in and no local users exist");
		}
	}

	// ------------------------------------------------------------------ settings

	/** A setter gives its value: keep it, so it wins over the properties, and put it into its field */
	@Override
	protected void give(String name, String value) {
		super.give(name, value);
		useSetting(name);
	}

	@Override
	public java.util.List<SettingDescriptor> getSettingDescriptors() {
		java.util.List<SettingDescriptor> ret = super.getSettingDescriptors();
		// SMTP also refuses mail without TLS, which the framework's wording doesn't say
		ret.replaceAll(d -> d.getKey().equals(PROPERTY_REQUIRE_TLS) ? requireTlsDescriptor() : d);
		ret.replaceAll(d -> d.getKey().equals(PROPERTY_LISTENERS) ? d.withDescription(PORTS_HELP).withSuggestedValue(SUGGESTED_PORTS) : d);
		ret.add(requireTlsForLoginDescriptor());
		ret.addAll(SmtpSettings.descriptors(this::setting, this::give));
		return ret;
	}

	/** The ports mail programs send through, filled in at installation: TLS from the start on 465, STARTTLS on 587 */
	private static final String SUGGESTED_PORTS = "name=tls,port=" + SUBMISSIONS_PORT + ",secure=true;name=user,port="
			+ SUBMISSION_PORT + ",secure=false,requireTls=true";

	private static final String PORTS_HELP = "The ports listened on besides the server's own. Usual ports: " + SMTP_PORT
			+ " (the server's own port) takes mail from other servers, with TLS and Require TLS off; " + SUBMISSIONS_PORT
			+ " is for mail programs, with TLS on; " + SUBMISSION_PORT
			+ " is for mail programs, with TLS off and Require TLS on. Ports with TLS or Require TLS need a key store.";

	private SettingDescriptor requireTlsDescriptor() {
		return SettingDescriptor.builder(PROPERTY_REQUIRE_TLS, SettingType.TRUE_FALSE)
				.section(SettingSections.TLS)
				.label("Require TLS")
				.description("Refuse logins and mail on a connection that is not using TLS. Leave it off on port 25, where "
						+ "senders that don't use TLS would be turned away. Each port in Ports can say otherwise for itself. "
						+ "The server needs a key store for clients to be able to use TLS.")
				.defaultValue("false")
				.setter(value -> setRequireTls(Boolean.parseBoolean(value)))
				.getter(() -> String.valueOf(isRequireTls()))
				.build();
	}

	private SettingDescriptor requireTlsForLoginDescriptor() {
		return SettingDescriptor.builder(PROPERTY_REQUIRE_TLS_FOR_LOGIN, SettingType.TRUE_FALSE)
				.section(SettingSections.TLS)
				.label("Require TLS for login")
				.description("Offer and accept a login only on a connection that is using TLS, so a password is never "
						+ "sent in the clear. Mail is still accepted without TLS unless Require TLS is on. "
						+ "Without a key store, nobody can log in while this is on.")
				.defaultValue("true")
				.setter(value -> setRequireTlsForLogin(Boolean.parseBoolean(value)))
				.getter(() -> String.valueOf(isRequireTlsForLogin()))
				.build();
	}

	/**
	 * @return true if a login is offered and accepted only on a connection using TLS, the default
	 * @since 2.0.0
	 */
	public boolean isRequireTlsForLogin() {
		return requireTlsForLogin;
	}

	/** See {@link #isRequireTlsForLogin()}. */
	public void setRequireTlsForLogin(boolean requireTlsForLogin) {
		this.requireTlsForLogin = requireTlsForLogin;
	}

	@Override
	public synchronized void applySettings(java.util.Map<String, String> values) {
		super.applySettings(values);
		// these need more than their own value: the list a file system (the data store), spam all of its settings
		if (values.containsKey(propertyName("dmarc.publicSuffixList"))) {
			useSetting("dmarc.publicSuffixList");
		}
		if (values.keySet().stream().anyMatch(n -> n.startsWith(propertyName("spam.")))) {
			useSpamSettings();
		}
		if (ownsQueue && !queueStarted) {
			queue = null; // made before these values: the next start makes it again with them
		}
	}

	/** The settings of the queue: how it delivers mail, signs it and reports on it */
	private java.util.Properties deliverySettings() {
		java.util.Properties ret = new java.util.Properties();
		for (String name : SmtpSettings.DELIVERY) {
			String v = setting(name);
			if (v != null) {
				ret.setProperty(name, v);
			}
		}
		return ret;
	}

	/** The settings {@link #useSetting} puts into a field; the queue reads its own when it starts */
	private static final String[] FIELD_SETTINGS = {
			"requireTls", PROPERTY_REQUIRE_TLS_FOR_LOGIN, "hostname", "maxMessageSize", "maxRecipients",
			"maxHops", "maxNonMailCommands", "relayNetworks", QUEUE,
			"dkim.verify", "spf.check", "spf.rejectFail", "dmarc.check",
			"dmarc.enforce", "dmarc.publicSuffixList", "arc.verify", "dnsbl.zones",
			"checks.logOnly", "rdns.require", "helo.check", "pregreet.delay",
			"rate.connectionsPerMinute", "rate.maxConcurrent", "rate.messagesPerMinute", "rate.recipientsPerMinute",
			PROPERTY_RATE_USER_MESSAGES_PER_MINUTE, PROPERTY_RATE_USER_RECIPIENTS_PER_MINUTE, PROPERTY_RATE_USER_MESSAGES_PER_DAY, PROPERTY_RATE_USER_RECIPIENTS_PER_DAY,
	};

	/** Read this server's own settings, under its prefix */
	@Override
	protected void readServerSettings() {
		for (String name : FIELD_SETTINGS) {
			useSetting(name);
		}
		useSpamSettings();
	}

	/**
	 * Values given to this server have each set their own field ({@link #give}), so nothing is read again: what was
	 * set in code stays.
	 */
	@Override
	protected void serverSettingsApplied() {
	}

	/** Put one setting into its field, or its default when it has no value; a name that has no field is left */
	private void useSetting(String name) {
		switch (name) {
		case "requireTls":
			if (setting(name) != null) {
				setRequireTls(setting(name, false));
			}
			break;
		case PROPERTY_REQUIRE_TLS_FOR_LOGIN:
			if (setting(name) != null) {
				setRequireTlsForLogin(setting(name, true));
			}
			break;
		case "hostname":
			hostname = setting(name); // required: start() says so
			break;
		case "maxMessageSize":
			maxMessageSize = setting(name, DEFAULT_MAX_MESSAGE_SIZE);
			break;
		case "maxRecipients":
			maxRecipients = setting(name, 100);
			break;
		case "maxHops":
			maxHops = setting(name, 100);
			break;
		case "maxNonMailCommands":
			maxNonMailCommands = Math.max(0, setting(name, DEFAULT_MAX_NON_MAIL_COMMANDS));
			break;
		case "relayNetworks":
			String networks = setting(name);
			relayNetworks = networks == null ? AddressMatcher.NONE : AddressMatcher.parse(networks);
			break;
		case QUEUE:
			String q = setting(name);
			queueLocation = q == null ? QUEUE_DIRECTORY : q;
			break;
		case "dkim.verify":
			deliveryConfig.getDkim().setVerify(setting(name, true));
			break;
		case "spf.check":
			deliveryConfig.getSpf().setCheck(setting(name, true));
			break;
		case "spf.rejectFail":
			deliveryConfig.getSpf().setRejectFail(setting(name, false));
			break;
		case "dmarc.check":
			deliveryConfig.getDmarc().setCheck(setting(name, true));
			break;
		case "dmarc.enforce":
			deliveryConfig.getDmarc().setEnforce(setting(name, false));
			break;
		case "dmarc.publicSuffixList":
			String psl = setting(name);
			if (psl != null) {
				try {
					deliveryConfig.getDmarc().setPublicSuffixList(PublicSuffixList.load(getFileSourceFactory().resolve(psl)));
				} catch (IOException e) {
					logError("Can't read the public suffix list " + FileSourceFactory.safe(psl) + "; using the included copy", e);
				}
			}
			break;
		case "arc.verify":
			deliveryConfig.getArc().setVerify(setting(name, true));
			break;
		case "dnsbl.zones":
			String zones = setting(name);
			connectionChecks.getDnsbl().setZones(zones == null ? new ArrayList<>() : java.util.Arrays.asList(zones.split("[,\\s]+")));
			break;
		case "checks.logOnly":
			connectionChecks.setLogOnly(setting(name, false));
			break;
		case "rdns.require":
			connectionChecks.setRequireReverseDns(setting(name, false));
			break;
		case "helo.check":
			connectionChecks.setCheckHelo(setting(name, false));
			break;
		case "pregreet.delay":
			connectionChecks.setPregreetMillis(durationSetting(name, 0L));
			break;
		case "rate.connectionsPerMinute":
			connectionChecks.setMaxConnectionsPerMinute(setting(name, 0));
			break;
		case "rate.maxConcurrent":
			connectionChecks.setMaxConcurrentPerAddress(setting(name, 0));
			break;
		case "rate.messagesPerMinute":
			connectionChecks.setMaxMessagesPerMinute(setting(name, 0));
			break;
		case "rate.recipientsPerMinute":
			connectionChecks.setMaxRecipientsPerMinute(setting(name, 0));
			break;
		case PROPERTY_RATE_USER_MESSAGES_PER_MINUTE:
			connectionChecks.setMaxUserMessagesPerMinute(setting(name, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_MINUTE));
			break;
		case PROPERTY_RATE_USER_RECIPIENTS_PER_MINUTE:
			connectionChecks.setMaxUserRecipientsPerMinute(setting(name, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_MINUTE));
			break;
		case PROPERTY_RATE_USER_MESSAGES_PER_DAY:
			connectionChecks.setMaxUserMessagesPerDay(setting(name, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_DAY));
			break;
		case PROPERTY_RATE_USER_RECIPIENTS_PER_DAY:
			connectionChecks.setMaxUserRecipientsPerDay(setting(name, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_DAY));
			break;
		default:
			break;
		}
	}

	/** The spam provider and its settings (spam.*) are configured together; the per-domain overrides are the queue's */
	private void useSpamSettings() {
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

	/** A queue setting, or null */
	private static String queueSetting(java.util.Properties q, String name) {
		String v = q.getProperty(name);
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/**
	 * Use the delivery settings.
	 *
	 * @throws IOException if a required one is wrong, or the registry can't list the domains
	 */
	private void useQueueSettings(java.util.Properties q) throws IOException {
		String where = "";
		checkQueueSettings(q, where); // before anything is changed: a refused queue leaves nothing behind
		try {
			applyQueueSettings(q, where);
		} catch (RuntimeException e) {
			throw new IOException("Wrong delivery settings: " + e.getMessage(), e);
		}
	}

	/** The delivery settings that must be there, or be right, before any is used */
	private void checkQueueSettings(java.util.Properties q, String where) throws IOException {
		syncInterval(q);
		String pw = queueSetting(q, "smartHost.password");
		if (pw != null && !us.bringardner.parley.files.credentials.CredentialRef.isReference(pw)) {
			throw new IOException("smartHost.password must name where the password is kept (@keychain:..., @file:..., @env:...), not hold it"
					+ where);
		}
		String smartHost = queueSetting(q, "smartHost");
		if (smartHost != null && smartHost.matches("[^:\\[\\]]+:\\d+")) {
			throw new IOException("smartHost is the host only (" + smartHost + "): put the port in smartHost.port" + where);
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
		String v = setting(name);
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
		String max = setting("dnsCache.maxEntries");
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
		String share = setting("dnsCache.share");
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
		c.setSpamDomains(spamOverrides(queueSetting(q, "spam.domains")));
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
				ParleyDnsMxResolver r = list == null ? ParleyDnsMxResolver.iterative() : ParleyDnsMxResolver.forServers(list);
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
	/** How often a shared queue is looked at: {@value #QUEUE_SYNC_INTERVAL}, else the queue's default */
	private static long syncInterval(java.util.Properties q) throws IOException {
		String v = queueSetting(q, QUEUE_SYNC_INTERVAL);
		if (v == null) {
			return MailQueue.DEFAULT_SYNC_INTERVAL;
		}
		long ret;
		try {
			ret = queueDuration(QUEUE_SYNC_INTERVAL, v);
		} catch (IllegalArgumentException e) {
			throw new IOException("Wrong delivery settings: " + e.getMessage(), e);
		}
		// a number without a unit is milliseconds: "60" would look at the store without pause
		if (ret < 1000) {
			throw new IOException(QUEUE_SYNC_INTERVAL + "=" + v + " is less than a second: give a unit, as in 60s");
		}
		return ret;
	}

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

	/**
	 * Which domains have a spam filter of their own: each domain's {@value #SPAM_FILTER} attribute. The older
	 * {@code spam.domains} setting still counts for a domain without the attribute, and is copied into the
	 * attribute when the registry takes changes, so the choice is then the domain's own.
	 *
	 * @param setting the {@code spam.domains} setting, or null
	 * @return domain (lower case) to {@code off} or a filter's id
	 */
	private java.util.Map<String, String> spamOverrides(String setting) throws IOException {
		java.util.Map<String, String> ret = new java.util.LinkedHashMap<>(
				us.bringardner.parley.smtp.spam.Spam.parseDomains(setting == null ? "" : setting));
		if (getUserRegistry() == null) {
			return ret;
		}
		us.bringardner.parley.iam.PrincipalChanges move = new us.bringardner.parley.iam.PrincipalChanges();
		List<String> moved = new ArrayList<>();
		for (us.bringardner.parley.iam.ParleyPrincipal d : registryDomainPrincipals()) {
			String name = d.getName().trim().toLowerCase(Locale.ROOT);
			Object own = d.getAttribute(SPAM_FILTER);
			if (own == null) {
				if (ret.containsKey(name)) {
					move.setAttribute(d.getName(), SPAM_FILTER, ret.get(name));
					moved.add(name);
				}
				continue;
			}
			String filter = own.toString().trim().toLowerCase(Locale.ROOT);
			if (filter.isEmpty() || filter.equals(SPAM_FILTER_DEFAULT)) {
				ret.remove(name);
			} else {
				ret.put(name, filter);
			}
		}
		if (!moved.isEmpty()) {
			try {
				if (getUserRegistry().apply(UserRegistry.SUPER_USER, move)) {
					logInfo("Moved the spam.domains setting of " + moved + " to the domains in the user registry");
				}
			} catch (IOException | RuntimeException e) {
				logInfo("The spam.domains setting of " + moved + " stays a setting: the user registry takes no change ("
						+ e.getMessage() + ")");
			}
		}
		return ret;
	}

	/** A domain's DKIM selector (an attribute of the domain) */
	public static final String DKIM_SELECTOR = "dkim.selector";
	/** A domain's DKIM private key: a file, as a path or a filesource: URL (an attribute of the domain) */
	public static final String DKIM_KEY = "dkim.key";
	/**
	 * A domain attribute: the spam filter of the domain's mail, {@code off}, a filter's id, or {@value #SPAM_FILTER_DEFAULT}
	 * for the server's own, which is also what a domain without it has
	 */
	public static final String SPAM_FILTER = "spam.filter";
	/** The value of {@link #SPAM_FILTER} that means the server's own filter */
	public static final String SPAM_FILTER_DEFAULT = "default";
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
	private String reloadQueueSettings() throws IOException {
		String where = "";
		java.util.Properties q = deliverySettings();
		long sync = syncInterval(q);
		List<String> domainList = registryDomains();
		List<DkimSigner> signers;
		try {
			signers = registryDkimSigners(queueSetting(q, "dkim.headers"));
		} catch (IOException | GeneralSecurityException | RuntimeException e) {
			throw new IOException("Can't load the DKIM keys of the domains: " + e.getMessage(), e);
		}
		String shared = sharedDkimDomain(signers);
		openSystemKey(signers, shared, queueSetting(q, "dkim.headers"), domainList);
		List<String> signed = new ArrayList<>();
		for (DkimSigner s : signers) {
			signed.add(s.getDomain());
		}
		java.util.Map<String, String> spamDomains;
		try {
			spamDomains = spamOverrides(queueSetting(q, "spam.domains")); // wrong settings change nothing
		} catch (RuntimeException e) {
			throw new IOException("Wrong spam settings" + where + ": " + e.getMessage(), e);
		}
		DeliveryConfig c = getQueue().getConfig();
		getQueue().setSyncInterval(sync);
		// the keys before the domains: a new domain is local only once they are there
		c.setSpamDomains(spamDomains);
		c.getDkim().setSigners(signers);
		c.getDkim().setShared(shared);
		c.setLocalDomains(domainList);
		String msg = "Mail queue settings read again" + where + ": domains " + c.getLocalDomains() + ", DKIM keys for " + signed + (shared == null ? "" : ", shared key " + shared) + ", spam overrides for " + spamDomains.size() + " domains";
		logInfo(msg);
		return msg;
	}

	// ------------------------------------------------------------------ the mail system's signing key

	// One key for every server on this mail store. A domain without a key of its own signs with it once its record
	// can be looked up; until then the server hands the record over as an admin request.

	/** How often the domains are looked at, in milliseconds (the answers are kept, see {@link DkimPublication}) */
	private static final long DKIM_CHECK_INTERVAL = 30_000;

	private volatile DkimPublication publication;
	/** The MX, SPF and DMARC records of the local domains; null when this server doesn't look after them */
	private volatile MailDnsRecords mailRecords;
	/** how MX records are found; null for the usual way (tests set their own) */
	private volatile Function<String, LookupResult<RR>> mxLookup;
	private java.util.concurrent.ScheduledExecutorService dkimChecks;

	private void startSystemKey() {
		try {
			List<DkimSigner> signers = registryDkimSigners(null);
			openSystemKey(signers, sharedDkimDomain(signers), queueSetting(deliverySettings(), "dkim.headers"), registryDomains());
		} catch (IOException | GeneralSecurityException | RuntimeException e) {
			logError("Can't set up the mail signing key; domains without a key of their own are sent unsigned", e);
		}
		mailRecords = new MailDnsRecords(() -> getDkim().getLookup(), this::mxLookup, this::getHostname);
		dkimChecks = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
			Thread t = new Thread(r, "dns-records");
			t.setDaemon(true);
			return t;
		});
		// the first look is at once: a request is listed only for a record that was looked for and not found
		dkimChecks.scheduleWithFixedDelay(() -> {
			checkDkimRecords();
			checkMailRecords();
		}, 0, DKIM_CHECK_INTERVAL,
				java.util.concurrent.TimeUnit.MILLISECONDS);
	}

	private void stopSystemKey() {
		if (dkimChecks != null) {
			dkimChecks.shutdownNow();
			dkimChecks = null;
		}
		publication = null;
		mailRecords = null;
		if (ownsQueue) {
			getDkim().setSystemKey(null, null);
		}
	}

	/**
	 * Read the mail system's key, making it when the store has none. Nothing is done while there are no local
	 * domains. An existing installation's shared key, the primary domain's, becomes the system's with its selector.
	 *
	 * @param primary the primary domain when it has a key, else null
	 */
	private synchronized void openSystemKey(List<DkimSigner> signers, String primary, String headers, List<String> domains)
			throws IOException {
		if (domains.isEmpty() || !ownsQueue) {
			return;
		}
		try {
			SharedDkimKey.Existing existing = null;
			for (us.bringardner.parley.iam.ParleyPrincipal d : registryDomainPrincipals()) {
				if (primary == null || !d.getName().trim().equalsIgnoreCase(primary)) {
					continue;
				}
				FileSource file = getFileSourceFactory().resolve(d.getAttribute(DKIM_KEY).toString().trim());
				String pem;
				try (InputStream in = file.getInputStream()) {
					pem = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII);
				}
				if (!SharedDkimKey.usable(us.bringardner.parley.smtp.dkim.DkimKeys.privateKey(pem))) {
					return; // not an RSA key: it stays shared as it was
				}
				existing = new SharedDkimKey.Existing(d.getAttribute(DKIM_SELECTOR).toString().trim(), pem);
			}
			SharedDkimKey key = SharedDkimKey.open(getMaildropRoot(), existing);
			// the domain is replaced by the sender's
			DkimSigner signer = new DkimSigner("shared.invalid", key.getSelector(), key.getPrivateKey());
			if (headers != null && !headers.trim().isEmpty()) {
				signer.setHeaders(java.util.Arrays.asList(headers.trim().split("\\s*[,:]\\s*")));
			}
			DkimPublication made = publication;
			if (made == null || !made.getKey().getRecord().equals(key.getRecord())) {
				made = new DkimPublication(key, () -> getDkim().getLookup()); // else what was looked up stays known
			}
			publication = made;
			DkimPublication answers = made;
			getDkim().setSystemKey(signer, answers::isPublished);
		} catch (GeneralSecurityException e) {
			throw new IOException("Can't use the mail signing key: " + e.getMessage(), e);
		}
	}

	/** The local domains that sign with the system's key: those with no key of their own, nor one above them */
	private List<String> systemKeyDomains() throws IOException {
		List<String> ret = new ArrayList<>();
		for (String d : registryDomains()) {
			String name = d.toLowerCase(Locale.ROOT);
			if (getDkim().signerFor(name) == null) {
				ret.add(name);
			}
		}
		java.util.Collections.sort(ret);
		return ret;
	}

	/** Look for the records of the domains that sign with the system's key (the answers are kept for a while) */
	public void checkDkimRecords() {
		DkimPublication p = publication;
		if (p == null) {
			return;
		}
		try {
			for (String d : systemKeyDomains()) {
				if (Thread.currentThread().isInterrupted()) {
					return;
				}
				p.isPublished(d);
			}
		} catch (IOException | RuntimeException e) {
			logError("Can't check the mail signing records", e);
		}
	}

	/** Look for the MX, SPF and DMARC records of the local domains (the answers are kept for a while) */
	public void checkMailRecords() {
		MailDnsRecords records = mailRecords;
		if (records == null) {
			return;
		}
		try {
			for (String d : registryDomains()) {
				if (Thread.currentThread().isInterrupted()) {
					return;
				}
				records.check(d);
			}
		} catch (IOException | RuntimeException e) {
			logError("Can't check the mail DNS records", e);
		}
	}

	/** Replace how MX records are found (for tests); set it before the server starts */
	void setMxLookup(Function<String, LookupResult<RR>> lookup) {
		this.mxLookup = lookup;
	}

	/** The delivery resolver's DNS when that is parley-dns, else parley-dns from the root servers */
	private Function<String, LookupResult<RR>> mxLookup() {
		Function<String, LookupResult<RR>> set = mxLookup;
		if (set != null) {
			return set;
		}
		MxResolver r = getDeliveryConfig().getResolver();
		if (r instanceof ParleyDnsMxResolver) {
			return name -> ((ParleyDnsMxResolver) r).records(name, DNS.MX);
		}
		try {
			ParleyDnsMxResolver iterative = ParleyDnsMxResolver.iterative();
			return name -> iterative.records(name, DNS.MX);
		} catch (IOException e) {
			return name -> Lookup.records(name, DNS.MX);
		}
	}

	/**
	 * The DNS records mail needs that are not there yet (label {@code dns.record}): each local domain's MX, SPF and
	 * DMARC records, and those of the mail signing key. While no domain has the key, one request for the records every
	 * domain shares; after that one for each domain still without it.
	 */
	@Override
	public us.bringardner.parley.net.server.AdminRequestProducer getAdminRequestProducer() {
		DkimPublication p = publication;
		MailDnsRecords records = mailRecords;
		if (p == null && records == null) {
			return null;
		}
		return () -> {
			List<us.bringardner.parley.net.server.AdminRequest> ret = new ArrayList<>();
			if (records != null) {
				try {
					ret.addAll(records.requests(registryDomains()));
				} catch (IOException e) {
					throw new IllegalStateException("The user registry can't say which domains there are: " + e.getMessage());
				}
			}
			if (p != null) {
				ret.addAll(dkimRequests(p));
			}
			return ret;
		};
	}

	private List<us.bringardner.parley.net.server.AdminRequest> dkimRequests(DkimPublication p) {
		List<String> missing = new ArrayList<>();
		boolean any = false;
		try {
			for (String d : systemKeyDomains()) {
				Boolean published = p.known(d);
				any |= Boolean.TRUE.equals(published);
				if (Boolean.FALSE.equals(published)) {
					missing.add(d);
				}
			}
		} catch (IOException e) {
			throw new IllegalStateException("The user registry can't say which domains there are: " + e.getMessage());
		}
		List<us.bringardner.parley.net.server.AdminRequest> ret = new ArrayList<>();
		String details = "name: " + p.getKey().getSelector() + "._domainkey\ntype: TXT\nvalue: " + p.getKey().getRecord();
		if (!any && !missing.isEmpty()) {
			ret.add(new us.bringardner.parley.net.server.AdminRequest("dkim", "dns.record",
					"Publish the mail signing key for every domain", details));
		} else {
			for (String d : missing) {
				ret.add(new us.bringardner.parley.net.server.AdminRequest("dkim " + d, "dns.record",
						"Publish the mail signing key for " + d, details + "\ndomain: " + d));
			}
		}
		return ret;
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

	/** False when the mail store can't hold a non-ASCII name, see {@link #isSmtpUtf8Available()} */
	private volatile boolean smtpUtf8Available = true;

	/**
	 * Whether SMTPUTF8 (RFC 6531) is offered: false when a mailbox with a non-ASCII name couldn't be stored, because
	 * the mail store is on local files and the Java VM's character set for file names can't write such a name (a
	 * process started without a UTF-8 locale). Decided when the store is claimed.
	 */
	public boolean isSmtpUtf8Available() {
		return smtpUtf8Available;
	}

	/**
	 * @param root the mail store
	 * @param fileNames the character set file names are written in
	 * @return false if the store is on local files and {@code fileNames} can't write every name. A store that
	 *         isn't local files (a database) doesn't depend on it.
	 */
	public static boolean canStoreAnyName(FileSource root, java.nio.charset.Charset fileNames) {
		// an accented letter and a Chinese one: a single-byte character set has at most one of them
		return !(root instanceof us.bringardner.parley.files.fileproxy.FileProxy)
				|| fileNames.newEncoder().canEncode("\u00e9\u4e2d");
	}

	private void checkFileNames() throws IOException {
		String name = System.getProperty("sun.jnu.encoding");
		smtpUtf8Available = name == null || canStoreAnyName(getMaildropRoot(), java.nio.charset.Charset.forName(name));
		if (!smtpUtf8Available) {
			logWarn("SMTPUTF8 is not offered: file names are written in " + name + ", which can't hold non-ASCII addresses."
					+ " Start the server with a UTF-8 locale (LANG=C.UTF-8) to offer it.");
		}
	}

	/**
	 * The queue and the DMARC reports start once the store is claimed, so nothing is delivered from a store another
	 * server owns.
	 */
	@Override
	protected synchronized void storeClaimed() throws IOException {
		checkFileNames();
		startQueue();
	}

	/** The queue stops before the store claim is given up. */
	@Override
	protected synchronized void releasingStore() {
		stopQueue();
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
		if (ownsQueue) {
			startSystemKey();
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

	private synchronized void stopQueue() {
		if (queueStarted) {
			stopSystemKey();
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

	/** The page for the queue, see {@link SmtpWebInterface} */
	@Override
	public us.bringardner.parley.net.server.WebInterface getWebInterface() {
		return new SmtpWebInterface(this);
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
				if (dir.getChild(MailQueue.SETTINGS_FILE).isFile()) {
					logWarn(MailQueue.SETTINGS_FILE + " in " + dir.getAbsolutePath()
							+ " is not read: the delivery settings are this server's own (" + propertyName("*") + ")");
				}
				java.util.Properties settings = deliverySettings();
				useQueueSettings(settings);
				deliveryConfig.setMaildropRoot(root);
				deliveryConfig.setUserRegistry(getUserRegistry());
				QueueHistory history = QueueHistory.fromSettings(root, settings);
				MailQueue made = new MailQueue(dir, deliveryConfig);
				made.setSyncInterval(syncInterval(settings));
				made.setReloader(() -> reloadQueueSettings());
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

	/** Share another server's queue (e.g. another server's queue in the same JVM). */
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
		return Math.toIntExact(Math.min(getMaxIdleTime(), Integer.MAX_VALUE));
	}

	/** Close sessions that send nothing for this long (RFC 5321 section 4.5.3.2.7: at least 5 minutes). */
	public void setTimeout(int timeout) {
		setMaxIdleTime(timeout);
	}

	/**
	 * The login time limit is 5 minutes unless it is set. It applies to a connection until it logs in or starts mail
	 * (MAIL, see {@link us.bringardner.parley.smtp.server.commands.Mail}): a server delivering mail has no login.
	 */
	@Override
	protected int getDefaultLoginTimeLimit() {
		return DEFAULT_LOGIN_TIME_LIMIT_MILLIS;
	}

	public int getMaxNonMailCommands() {
		return maxNonMailCommands;
	}

	/** Close a connection that sends more than this many commands that start no mail (NOOP, RSET, VRFY) since its last MAIL; 0: no limit. */
	public void setMaxNonMailCommands(int max) {
		this.maxNonMailCommands = Math.max(0, max);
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
