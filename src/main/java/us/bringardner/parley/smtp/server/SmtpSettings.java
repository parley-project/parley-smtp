package us.bringardner.parley.smtp.server;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.UnaryOperator;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.core.setting.SettingSections;
import us.bringardner.parley.core.setting.SettingType;
import us.bringardner.parley.core.util.Durations;
import us.bringardner.parley.files.ConnectionSetting;
import us.bringardner.parley.smtp.abuse.ConnectionChecks;
import us.bringardner.parley.smtp.dmarc.DmarcReporter;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.queue.DnsMxResolver;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.QueueHistory;
import us.bringardner.parley.smtp.spam.NullSpamFilter;
import us.bringardner.parley.smtp.spam.SpamProvider;
import us.bringardner.parley.smtp.spam.SpamProviders;

/**
 * SMTP's own settings, described for a program that configures servers (parley-server-admin). The
 * descriptions of what every server has (ports, TLS, logins, the data store ...) come from parley-net.
 */
final class SmtpSettings {

	/** The settings of how the queue delivers mail, signs it and reports on it */
	static final List<String> DELIVERY = List.of("postmaster", "workers", SmtpServer.QUEUE_SYNC_INTERVAL, "retry", "maxAge", "delayWarning", "remotePort", "tls",
			"smartHost", "smartHost.port", "smartHost.user", "smartHost.password", "smartHost.auth", "smartHost.tls",
			"resolver", "preferIpv6", "dnsServers", "dnsCache.maxEntries", "dnsCache.share", "mxCache.maxEntries",
			"mxCache.expireAfter", "mxCache.notFoundExpireAfter", "mxCache.share", "dkim.headers", "arc.seal", "arc.domain",
			"arc.trustedSealers", "dmarc.aggregateReports", "dmarc.failureReports", "dmarc.reportOrgName", "dmarc.reportEmail",
			"dmarc.reportInterval", "dmarc.maxFailureReportsPerHour", "spam.domains", QueueHistory.HISTORY_PROP,
			QueueHistory.DIRECTORY_PROP, QueueHistory.DAYS_PROP, QueueHistory.FILE_SOURCE_PROP);

	private static final String MAIL = "Mail limits";
	private static final String INCOMING = "Checks of incoming mail";
	private static final String CLIENT = "Checks of the client";
	private static final String RATE = "Rate limits";
	private static final String SPAM = "Spam";
	private static final String DELIVERING = "Delivery";
	private static final String SMART_HOST = "Smart host";
	private static final String DNS = "DNS";
	private static final String SIGNING = "Signing";
	private static final String REPORTS = "DMARC reports";
	private static final String HISTORY = "Queue history";

	private final List<SettingDescriptor> ret = new ArrayList<>();
	private final UnaryOperator<String> current;
	private final BiConsumer<String, String> put;

	private SmtpSettings(UnaryOperator<String> current, BiConsumer<String, String> put) {
		this.current = current;
		this.put = put;
	}

	/**
	 * @param current a setting's value by its key, or null when it has none
	 * @param put takes a value given to a setting
	 */
	static List<SettingDescriptor> descriptors(UnaryOperator<String> current, BiConsumer<String, String> put) {
		SmtpSettings s = new SmtpSettings(current, put);
		s.mail();
		s.delivery();
		return s.ret;
	}

	private SettingDescriptor.Builder builder(String section, String key, SettingType type, String def, String label, String description) {
		return SettingDescriptor.builder(key, type).section(section).label(label).description(description).defaultValue(def)
				.setter(v -> put.accept(key, v)).getter(() -> {
					String v = current.apply(key);
					return v == null ? def : v;
				});
	}

	private void add(String section, String key, SettingType type, String def, String label, String description) {
		ret.add(builder(section, key, type, def, label, description).build());
	}

	private void flag(String section, String key, boolean def, String label, String description) {
		add(section, key, SettingType.TRUE_FALSE, String.valueOf(def), label, description);
	}

	private void number(String section, String key, long def, String label, String description) {
		ret.add(builder(section, key, SettingType.WHOLE_NUMBER, String.valueOf(def), label, description).min(0).build());
	}

	private void time(String section, String key, long millis, String label, String description) {
		add(section, key, SettingType.TIME_SPAN, Durations.format(millis), label, description);
	}

	private void text(String section, String key, String def, String label, String description) {
		add(section, key, SettingType.TEXT, def, label, description);
	}

	private void list(String section, String key, String def, String label, String description) {
		add(section, key, SettingType.LIST, def, label, description);
	}

	private void choice(String section, String key, String def, String label, String description, String... words) {
		ret.add(builder(section, key, SettingType.CHOICE, def, label, description).allowed(words).build());
	}

	private void mail() {
		// with the ports, where someone setting up a server looks for its public name
		ret.add(SettingDescriptor.builder("hostname", SettingType.TEXT).section(SettingSections.PORTS).label("Host name").required(true)
				.description("The name the server gives in its greeting, Received headers, HELO, bounces and reports.")
				.setter(v -> put.accept("hostname", v)).getter(() -> current.apply("hostname") == null ? "" : current.apply("hostname")).build());
		number(MAIL, "maxMessageSize", SmtpServer.DEFAULT_MAX_MESSAGE_SIZE, "Largest message", "In bytes.");
		number(MAIL, "maxRecipients", 100, "Most recipients", "Recipients of one message.");
		number(MAIL, "maxHops", 100, "Most hops", "A message with more Received headers than this is refused as a mail loop.");
		number(MAIL, "maxNonMailCommands", SmtpServer.DEFAULT_MAX_NON_MAIL_COMMANDS, "Most commands without mail",
				"A connection that sends more NOOP, RSET or VRFY than this since its last MAIL is closed. 0: no limit.");
		list(MAIL, "relayNetworks", "", "Relay networks",
				"Addresses and networks (10.0.0.0/8) that may send to other domains without logging in.");

		flag(INCOMING, "dkim.verify", true, "Verify DKIM", "Check the DKIM signatures of incoming mail.");
		flag(INCOMING, "spf.check", true, "Check SPF", "Check the sender's SPF record.");
		flag(INCOMING, "spf.rejectFail", false, "Refuse SPF fail", "Refuse mail whose SPF check fails.");
		flag(INCOMING, "dmarc.check", true, "Check DMARC", "Check the author domain's DMARC policy.");
		flag(INCOMING, "dmarc.enforce", false, "Enforce DMARC", "Do what the DMARC policy says with mail that fails.");
		add(INCOMING, "dmarc.publicSuffixList", SettingType.FILE_PATH, "", "Public suffix list", "A newer list than the included one.");
		flag(INCOMING, "arc.verify", true, "Verify ARC", "Check the ARC chain of incoming mail.");

		list(CLIENT, "dnsbl.zones", "", "Block lists", "DNS block lists a client that has not logged in is looked up in.");
		flag(CLIENT, "rdns.require", false, "Require reverse DNS", "Refuse a client that has not logged in and has no reverse DNS name.");
		flag(CLIENT, "helo.check", false, "Check HELO name", "Refuse a client that has not logged in and gives a wrong name at EHLO.");
		time(CLIENT, "pregreet.delay", 0, "Greeting delay", "Wait this long before the greeting and refuse a client that talks first. 0: off.");
		flag(CLIENT, "checks.logOnly", false, "Log only", "Log what these checks would refuse, without refusing.");

		number(RATE, "rate.connectionsPerMinute", 0, "Connections a minute", "From one address. 0: no limit.");
		number(RATE, "rate.maxConcurrent", 0, "Connections at once", "From one address. 0: no limit.");
		number(RATE, "rate.messagesPerMinute", 0, "Messages a minute", "From one address. 0: no limit.");
		number(RATE, "rate.recipientsPerMinute", 0, "Recipients a minute", "From one address. 0: no limit.");
		number(RATE, SmtpServer.PROPERTY_RATE_USER_MESSAGES_PER_MINUTE, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_MINUTE,
				"User's messages a minute", "Of a logged-in user. 0: no limit.");
		number(RATE, SmtpServer.PROPERTY_RATE_USER_RECIPIENTS_PER_MINUTE, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_MINUTE,
				"User's recipients a minute", "Of a logged-in user. 0: no limit.");
		number(RATE, SmtpServer.PROPERTY_RATE_USER_MESSAGES_PER_DAY, ConnectionChecks.DEFAULT_MAX_USER_MESSAGES_PER_DAY,
				"User's messages a day", "Of a logged-in user, in 24 hours. 0: no limit.");
		number(RATE, SmtpServer.PROPERTY_RATE_USER_RECIPIENTS_PER_DAY, ConnectionChecks.DEFAULT_MAX_USER_RECIPIENTS_PER_DAY,
				"User's recipients a day", "Of a logged-in user, in 24 hours. 0: no limit.");

		spam();
	}

	private void spam() {
		flag(SPAM, "spam.enabled", false, "Check for spam", "Ask the spam provider about incoming mail.");
		List<String> ids = new ArrayList<>();
		for (SpamProvider p : SpamProviders.all()) {
			ids.add(p.getId());
		}
		choice(SPAM, "spam.provider", NullSpamFilter.ID, "Spam provider", "What checks the mail.", ids.toArray(new String[0]));
		text(SPAM, "spam.rejectScore", "", "Refuse at score", "A message with this score or more is refused.");
		text(SPAM, "spam.quarantineScore", "", "Junk at score", "A message with this score or more goes to Junk.");
		number(SPAM, "spam.maxSize", 2097152, "Largest message checked", "In bytes.");
		time(SPAM, "spam.timeout", 5000, "Provider timeout", "How long to wait for the provider.");
		for (SpamProvider p : SpamProviders.all()) {
			for (ConnectionSetting c : p.getSettings()) {
				SettingType type = c.isSecret() ? SettingType.SECRET
						: c.kind() == ConnectionSetting.Kind.INTEGER ? SettingType.WHOLE_NUMBER : SettingType.TEXT;
				ret.add(builder(SPAM, "spam." + p.getId() + "." + c.key(), type, c.defaultValue() == null ? "" : c.defaultValue(), c.label(),
						c.description() == null ? "" : c.description()).advanced(c.advanced()).build());
			}
		}
		text(SPAM, "spam.domains", "", "Domains' providers", "Older way to give a domain another provider, or off (a.com:off,b.org:rspamd). Choose it on the domain's own page instead.");
	}

	private void delivery() {
		DeliveryConfig d = new DeliveryConfig();
		DmarcReporter r = d.getDmarc().getReporter();
		StringBuilder retry = new StringBuilder();
		for (long millis : d.getRetrySchedule()) {
			retry.append(retry.length() == 0 ? "" : ",").append(Durations.format(millis));
		}
		String[] tls = java.util.Arrays.stream(DeliveryConfig.TlsMode.values()).map(Enum::name).toArray(String[]::new);

		text(DELIVERING, SmtpServer.QUEUE, SmtpServer.QUEUE_DIRECTORY, "Queue folder",
				"Where mail waits to be delivered: a folder under the mail store's root.");
		text(DELIVERING, "postmaster", d.getPostmaster(), "Postmaster", "Who gets mail for postmaster.");
		number(DELIVERING, "workers", d.getWorkers(), "Delivery threads", "Messages delivered at once.");
		time(DELIVERING, SmtpServer.QUEUE_SYNC_INTERVAL, MailQueue.DEFAULT_SYNC_INTERVAL, "Check a shared queue every",
				"How often the queue is looked at for another server's messages. At least 1s.");
		list(DELIVERING, "retry", retry.toString(), "Retry after", "The waits between attempts.");
		time(DELIVERING, "maxAge", d.getMaxAge(), "Give up after", "A message not delivered by then is returned to its sender.");
		time(DELIVERING, "delayWarning", d.getDelayWarning(), "Warn of delay after", "The sender is told a message is still waiting.");
		number(DELIVERING, "remotePort", d.getRemotePort(), "Remote port", "The port of other domains' servers.");
		choice(DELIVERING, "tls", d.getTlsMode().name(), "TLS to other servers", "Whether STARTTLS is used.", tls);

		text(SMART_HOST, "smartHost", "", "Smart host", "Send all mail for other domains through this host.");
		number(SMART_HOST, "smartHost.port", d.getRelayPort(), "Port", "The smart host's port.");
		text(SMART_HOST, "smartHost.user", "", "User name", "For logging in to the smart host.");
		add(SMART_HOST, "smartHost.password", SettingType.SECRET, "", "Password", "Where the password is kept: @keychain:..., @file:... or @env:...");
		list(SMART_HOST, "smartHost.auth", "", "Login methods", "The SASL mechanisms to use.");
		choice(SMART_HOST, "smartHost.tls", d.getRelayTlsMode().name(), "TLS", "Whether STARTTLS is used with the smart host.", tls);

		choice(DNS, "resolver", "jdk", "Resolver", "What looks up mail servers.", "jdk", "parley-dns", "parley-dns-iterative");
		flag(DNS, "preferIpv6", false, "Prefer IPv6", "Try a server's IPv6 addresses first (parley-dns).");
		list(DNS, "dnsServers", "", "DNS servers", "Used when Resolver is parley-dns. Add :port if not 53. Empty: from the root servers.");
		number(DNS, "dnsCache.maxEntries", us.bringardner.parley.dns.resolve.Cache.getDefaultMaxEntries(), "DNS cache size",
				"Of parley-dns's answers. 0: no cache.");
		text(DNS, "dnsCache.share", "", "DNS cache name", "Servers that name the same one share a cache.");
		number(DNS, "mxCache.maxEntries", 10000, "MX cache size", "Domains kept by the JDK resolver. 0: no cache.");
		time(DNS, "mxCache.expireAfter", DnsMxResolver.DEFAULT_EXPIRE_AFTER_MILLIS, "Keep MX records", "How long.");
		time(DNS, "mxCache.notFoundExpireAfter", DnsMxResolver.DEFAULT_NOT_FOUND_EXPIRE_AFTER_MILLIS, "Keep missing domains", "How long.");
		text(DNS, "mxCache.share", "", "MX cache name", "Servers that name the same one share a cache.");

		list(SIGNING, "dkim.headers", "", "DKIM headers", "The headers that are signed. The keys are the domains' in the user registry.");
		flag(SIGNING, "arc.seal", d.getArc().isSeal(), "ARC seal", "Seal forwarded mail.");
		text(SIGNING, "arc.domain", "", "Seal domain", "Without one nothing is sealed.");
		list(SIGNING, "arc.trustedSealers", "", "Trusted sealers", "Domains whose ARC seals are believed.");

		flag(REPORTS, "dmarc.aggregateReports", r.isAggregate(), "Send aggregate reports", "Needs the organization name and address.");
		flag(REPORTS, "dmarc.failureReports", r.isFailure(), "Send failure reports", "Needs the organization name and address.");
		text(REPORTS, "dmarc.reportOrgName", "", "Organization name", "Who the reports are from.");
		text(REPORTS, "dmarc.reportEmail", "", "Report address", "The address the reports are from.");
		time(REPORTS, "dmarc.reportInterval", r.getIntervalMillis(), "Report every", "How often aggregate reports are sent.");
		number(REPORTS, "dmarc.maxFailureReportsPerHour", 10, "Most failure reports an hour", "To one domain.");

		flag(HISTORY, QueueHistory.HISTORY_PROP, true, "Keep a history", "Record what the queue did with each message.");
		number(HISTORY, QueueHistory.DAYS_PROP, 30, "Days kept", "Older history is deleted.");
		text(HISTORY, QueueHistory.DIRECTORY_PROP, "", "Folder", "Empty: in the mail store.");
		text(HISTORY, QueueHistory.FILE_SOURCE_PROP, "", "File system", "Of the folder, when it is not the mail store's.");
	}
}
