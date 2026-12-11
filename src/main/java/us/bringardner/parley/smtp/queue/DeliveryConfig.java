package us.bringardner.parley.smtp.queue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.smtp.dkim.Arc;
import us.bringardner.parley.smtp.dkim.Dkim;
import us.bringardner.parley.smtp.dkim.DkimSigner;
import us.bringardner.parley.smtp.dmarc.Dmarc;
import us.bringardner.parley.smtp.spf.Spf;

/** How the queue delivers mail: local domains and users, routing, retries. */
public class DeliveryConfig {

	private final Dkim dkim = new Dkim();
	private final Spf spf = new Spf();
	private final Dmarc dmarc = new Dmarc();
	private final Arc arc = new Arc();
	private volatile Map<String, String> spamDomains = java.util.Collections.emptyMap();

	/** TLS for outgoing connections. */
	public enum TlsMode {
		/** Never use STARTTLS. */
		NONE,
		/** Use STARTTLS when offered, without checking the certificate (RFC 7435). */
		OPPORTUNISTIC,
		/** Require STARTTLS and a valid certificate (for a smart host). */
		REQUIRED
	}

	private String hostname = "localhost";
	/** Replaced whole by {@link #setLocalDomains} (a reload), so a reader sees the old set or the new one */
	private volatile Set<String> localDomains = new CopyOnWriteArraySet<>();
	private FileSource maildropRoot;
	private UserRegistry userRegistry;
	/** Aliases a program gives with {@link #addAlias}; an empty map when the registry has them all */
	private volatile Map<String, List<String>> aliases = new ConcurrentHashMap<>();
	private String postmaster = "postmaster";
	private boolean createDefaultMailboxes = true;

	private MxResolver resolver = new DnsMxResolver();
	private int remotePort = 25;
	private String relayHost;
	private int relayPort = 587;
	private String relayUser;
	private String relayPassword;
	private List<String> relayAuthMechanisms = new ArrayList<>();
	private TlsMode tlsMode = TlsMode.OPPORTUNISTIC;
	private TlsMode relayTlsMode = TlsMode.REQUIRED;

	/** Minutes between attempts; the last value repeats. */
	private long[] retrySchedule = {60_000, 5 * 60_000, 15 * 60_000, 30 * 60_000, 60 * 60_000, 2 * 60 * 60_000};
	private long maxAge = 5L * 24 * 60 * 60_000;
	private long delayWarning = 4L * 60 * 60_000;
	private int connectTimeout = 30_000;
	private int readTimeout = 5 * 60_000;
	private int workers = 4;
	/** Messages larger than this are returned with headers only. */
	private long maxReturnSize = 1024 * 1024;

	public String getHostname() {
		return hostname;
	}

	public void setHostname(String hostname) {
		this.hostname = hostname;
	}

	/** Domains (lower case, A-labels) whose mail is delivered here. */
	public Set<String> getLocalDomains() {
		return localDomains;
	}

	public void addLocalDomain(String domain) {
		localDomains.add(asciiDomain(domain));
	}

	/**
	 * Use these domains, in place of the ones there were, all at once (a mail being received sees the
	 * old ones or the new ones).
	 *
	 * @since 2.0.0
	 */
	public void setLocalDomains(Collection<String> domains) {
		Set<String> set = new LinkedHashSet<>();
		for (String d : domains) {
			if (d != null && !d.trim().isEmpty()) {
				set.add(asciiDomain(d));
			}
		}
		localDomains = new CopyOnWriteArraySet<>(set);
	}

	/** A domain as the local domains keep it: lower case, A-labels */
	static String asciiDomain(String domain) {
		return java.net.IDN.toASCII(domain.trim(), java.net.IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
	}

	public boolean isLocalDomain(String asciiDomain) {
		return localDomains.contains(asciiDomain.toLowerCase(Locale.ROOT));
	}

	/**
	 * The local domain a domain is, or is under (the closest), or null
	 *
	 * @since 2.0.0
	 */
	public String localDomainOf(String asciiDomain) {
		if (asciiDomain == null) {
			return null;
		}
		String d = asciiDomain.toLowerCase(Locale.ROOT);
		Set<String> local = localDomains;
		while (true) {
			if (local.contains(d)) {
				return d;
			}
			int dot = d.indexOf('.');
			if (dot < 0) {
				return null;
			}
			d = d.substring(dot + 1);
		}
	}

	/**
	 * The DKIM signer for mail from a domain: the key of the domain, or of its closest parent with one
	 * ({@link Dkim#signerFor}), else the shared key ({@link Dkim#setShared}) when the domain is, or is
	 * under, a local domain, signing as that local domain; else null.
	 *
	 * @since 2.0.0
	 */
	public DkimSigner dkimSignerFor(String fromDomain) {
		DkimSigner s = getDkim().signerFor(fromDomain);
		return s != null ? s : getDkim().sharedSignerFor(localDomainOf(fromDomain));
	}

	public FileSource getMaildropRoot() {
		return maildropRoot;
	}

	public void setMaildropRoot(FileSource maildropRoot) {
		this.maildropRoot = maildropRoot;
	}

	/**
	 * @return the user registry local recipients are looked up in (the server's), or null when
	 * there are no local users
	 * @since 2.0.0 (was getAccessControl)
	 */
	public UserRegistry getUserRegistry() {
		return userRegistry;
	}

	/**
	 * @param userRegistry the user registry local recipients are looked up in, or null for none
	 * @since 2.0.0 (was setAccessControl)
	 */
	public void setUserRegistry(UserRegistry userRegistry) {
		this.userRegistry = userRegistry;
	}

	/** The aliases given by {@link #addAlias} (by lower-case local part: local user names or full addresses); the registry's are found by {@link #findAliasMembers}. */
	public Map<String, List<String>> getAliases() {
		return aliases;
	}

	public void addAlias(String alias, String... targets) {
		List<String> list = aliases.computeIfAbsent(alias.toLowerCase(Locale.ROOT), k -> new ArrayList<>());
		for (String t : targets) {
			list.add(t.trim());
		}
	}

	/**
	 * The attribute that gives a user or group an alias: {@code alias.} and the alias (a lower-case
	 * local part or full address) is the attribute's name, and its value is {@code true}. A
	 * principal has as many as it likes, and the registry finds who has one by that name.
	 *
	 * @since 2.0.0
	 */
	public static final String ALIAS_PREFIX = "alias.";

	/**
	 * The attribute that forwards a user's mail: addresses (outside the registry, or inside it)
	 * separated by {@code ;}. A copy goes to each, and the user's own mailbox keeps the mail too.
	 *
	 * @since 2.0.0
	 */
	public static final String FORWARD = "forward";

	/**
	 * The members of an alias: the users that have it as an attribute ({@link #ALIAS_PREFIX}), the
	 * members of a group that has it. An alias a program gave with {@link #addAlias} is that alone.
	 *
	 * @param key a lower-case local part or full address
	 * @return the members (user names or addresses), or null when nothing has this alias
	 * @throws IOException when the user registry can't answer now
	 * @since 2.0.0
	 */
	public List<String> findAliasMembers(String key) throws IOException {
		return findAliasMembers(key, true);
	}

	/**
	 * As {@link #findAliasMembers(String)}; with USEREGISTRY false only an alias a program gave is
	 * found (no question is put to the registry, which may not be able to answer).
	 */
	public List<String> findAliasMembers(String key, boolean useRegistry) throws IOException {
		String k = key.toLowerCase(Locale.ROOT);
		List<String> ret = null;
		List<String> fixed = aliases.get(k);
		if (fixed != null) {
			return new ArrayList<>(fixed); // given by a program: no need to ask the registry
		}
		UserRegistry registry = useRegistry ? userRegistry : null;
		if (registry != null) {
			for (ParleyPrincipal holder : registry.findByAttribute(ALIAS_PREFIX + k, "true")) {
				if (ret == null) {
					ret = new ArrayList<>();
				}
				if (holder.getKind() == UserRegistry.Kind.GROUP) {
					for (ParleyPrincipal m : registry.findMembers(holder)) {
						if (m.getKind() == UserRegistry.Kind.USER && !ret.contains(m.getName())) {
							ret.add(m.getName());
						}
					}
				} else if (!ret.contains(holder.getName())) {
					ret.add(holder.getName());
				}
			}
		}
		return ret;
	}

	/**
	 * The aliases of an aliases file's text, by lower-case alias, in the file's order (what an old
	 * aliases file is read as, to be moved into the user registry)
	 *
	 * @since 2.0.0
	 */
	public static Map<String, List<String>> parseAliases(String text) {
		Map<String, List<String>> ret = new java.util.LinkedHashMap<>();
		for (String line : text.split("\r?\n")) {
			int hash = line.indexOf('#');
			if (hash >= 0) {
				line = line.substring(0, hash);
			}
			int colon = line.indexOf(':');
			if (colon <= 0) {
				continue;
			}
			String[] targets = line.substring(colon + 1).split(",");
			List<String> list = new ArrayList<>();
			for (String t : targets) {
				if (!t.trim().isEmpty()) {
					list.add(t.trim());
				}
			}
			if (!list.isEmpty()) {
				ret.computeIfAbsent(line.substring(0, colon).trim().toLowerCase(Locale.ROOT), k -> new ArrayList<>()).addAll(list);
			}
		}
		return ret;
	}

	/** The user that receives postmaster mail (RFC 5321 section 4.5.1). */
	public String getPostmaster() {
		return postmaster;
	}

	public void setPostmaster(String postmaster) {
		this.postmaster = postmaster;
	}

	public boolean isCreateDefaultMailboxes() {
		return createDefaultMailboxes;
	}

	public void setCreateDefaultMailboxes(boolean createDefaultMailboxes) {
		this.createDefaultMailboxes = createDefaultMailboxes;
	}

	public MxResolver getResolver() {
		return resolver;
	}

	public void setResolver(MxResolver resolver) {
		this.resolver = resolver;
	}

	public int getRemotePort() {
		return remotePort;
	}

	public void setRemotePort(int remotePort) {
		this.remotePort = remotePort;
	}

	/** A smart host that receives all non-local mail, or null to deliver directly (MX). */
	public String getRelayHost() {
		return relayHost;
	}

	public void setRelayHost(String relayHost) {
		this.relayHost = relayHost;
	}

	public int getRelayPort() {
		return relayPort;
	}

	public void setRelayPort(int relayPort) {
		this.relayPort = relayPort;
	}

	public String getRelayUser() {
		return relayUser;
	}

	public void setRelayUser(String relayUser) {
		this.relayUser = relayUser;
	}

	public String getRelayPassword() {
		return relayPassword;
	}

	/**
	 * SASL mechanisms to log in to the smart host with, best first (SCRAM-SHA-256, SCRAM-SHA-1,
	 * CRAM-MD5, PLAIN, LOGIN). The first one the smart host offers is used. Empty (the default)
	 * means AUTH PLAIN. With SCRAM the password is never sent, and the smart host has to prove
	 * it knows it.
	 */
	public List<String> getRelayAuthMechanisms() {
		return relayAuthMechanisms;
	}

	public void setRelayAuthMechanisms(List<String> relayAuthMechanisms) {
		this.relayAuthMechanisms = relayAuthMechanisms == null ? new ArrayList<>()
				: new ArrayList<>(relayAuthMechanisms);
	}

	public void setRelayPassword(String relayPassword) {
		this.relayPassword = relayPassword;
	}

	public TlsMode getTlsMode() {
		return tlsMode;
	}

	public void setTlsMode(TlsMode tlsMode) {
		this.tlsMode = tlsMode;
	}

	public TlsMode getRelayTlsMode() {
		return relayTlsMode;
	}

	public void setRelayTlsMode(TlsMode relayTlsMode) {
		this.relayTlsMode = relayTlsMode;
	}

	public long[] getRetrySchedule() {
		return retrySchedule;
	}

	public void setRetrySchedule(long... retrySchedule) {
		if (retrySchedule.length == 0) {
			throw new IllegalArgumentException("Empty retry schedule");
		}
		this.retrySchedule = retrySchedule;
	}

	/** The wait before attempt {@code n + 1} after {@code n} failed attempts. */
	public long retryDelay(int attempts) {
		return retrySchedule[Math.min(Math.max(0, attempts - 1), retrySchedule.length - 1)];
	}

	public long getMaxAge() {
		return maxAge;
	}

	/** Give up (and return the message) after this long. */
	public void setMaxAge(long maxAge) {
		this.maxAge = maxAge;
	}

	public long getDelayWarning() {
		return delayWarning;
	}

	/** Tell the sender a message is delayed after this long. */
	public void setDelayWarning(long delayWarning) {
		this.delayWarning = delayWarning;
	}

	public int getConnectTimeout() {
		return connectTimeout;
	}

	public void setConnectTimeout(int connectTimeout) {
		this.connectTimeout = connectTimeout;
	}

	public int getReadTimeout() {
		return readTimeout;
	}

	public void setReadTimeout(int readTimeout) {
		this.readTimeout = readTimeout;
	}

	public int getWorkers() {
		return workers;
	}

	public void setWorkers(int workers) {
		this.workers = Math.max(1, workers);
	}

	public long getMaxReturnSize() {
		return maxReturnSize;
	}

	public void setMaxReturnSize(long maxReturnSize) {
		this.maxReturnSize = maxReturnSize;
	}

	/** DKIM signing keys and verification settings (RFC 6376). */
	public Dkim getDkim() {
		return dkim;
	}

	/** ARC settings (RFC 8617). */
	public Arc getArc() {
		return arc;
	}

	/** DMARC settings (RFC 7489). */
	public Dmarc getDmarc() {
		return dmarc;
	}

	/** SPF checking settings (RFC 7208). */
	public Spf getSpf() {
		return spf;
	}

	/**
	 * The spam overrides by recipient domain (lower case domain to "off" or a spam provider id), from the
	 * queue's {@code spam.domains}; which provider is the default, and its settings, are the SMTP server's.
	 */
	public Map<String, String> getSpamDomains() {
		return spamDomains;
	}

	public void setSpamDomains(Map<String, String> domains) {
		this.spamDomains = java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(domains));
	}
}
