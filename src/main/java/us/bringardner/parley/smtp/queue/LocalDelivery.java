package us.bringardner.parley.smtp.queue;

import us.bringardner.parley.io.IoUtils;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.mail.store.MailStore;
import us.bringardner.parley.mail.store.MailboxRegistry;
import us.bringardner.parley.smtp.MailAddress;

/**
 * Delivery to local users: the message goes into the user's INBOX, which is the
 * same directory the POP3 and IMAP servers use (the principal's
 * {@code maildrop} attribute, or the user name, under the maildrop root). Users are
 * looked up in the server's parley-iam user registry; a group is not a recipient.
 * IMAP sessions with INBOX selected see it at once.
 */
public final class LocalDelivery {

	/** The principal attribute naming the user's maildrop, as for POP3 and IMAP. */
	public static final String PARAMETER_MAILDROP = "maildrop";

	/** What a local part means here. */
	public static final class Target {
		/** The user (principal) name, or null for an alias. */
		public final String user;
		/** The user's INBOX directory. */
		public final FileSource inbox;
		/** For an alias: its members (user names or addresses). */
		public final List<String> members;
		/** For a user: the addresses that get a copy too ({@link DeliveryConfig#FORWARD}), or null. */
		public final List<String> forwards;

		Target(String user, FileSource inbox, List<String> members, List<String> forwards) {
			this.user = user;
			this.inbox = inbox;
			this.members = members;
			this.forwards = forwards;
		}
	}

	private final DeliveryConfig config;

	public LocalDelivery(DeliveryConfig config) {
		this.config = config;
	}

	/**
	 * What an address of a local domain means here. With several local domains (virtual domains)
	 * an address can be an alias or a user of its own domain ({@code sales@example.com},
	 * {@code tony@example.com}) or, as with one domain, of every local domain ({@code sales},
	 * {@code tony}). Aliases are looked up first, the full address before the local part, then
	 * users the same way; each with a {@code +detail} suffix, then without it. "postmaster" is
	 * always accepted (RFC 5321 section 4.5.1).
	 *
	 * @return the target, or null if the address doesn't exist here
	 * @throws IOException if the user list can't answer now (the recipient is tried again later)
	 */
	public Target find(MailAddress address) throws IOException {
		String local = address.getLocalPart();
		String domain = address.getAsciiDomain();
		List<String> keys = new ArrayList<>(4);
		if (domain != null && !domain.isEmpty()) {
			addKeys(keys, local, "@" + domain.toLowerCase(Locale.ROOT));
		}
		addKeys(keys, local, "");
		return find(keys, local, true);
	}

	/**
	 * Find a local part: an alias, a user, or "postmaster" (always accepted, RFC
	 * 5321 section 4.5.1). A "+detail" suffix is ignored if the full local part
	 * isn't known. Returns null for an unknown local part.
	 */
	public Target find(String localPart) throws IOException {
		List<String> keys = new ArrayList<>(2);
		addKeys(keys, localPart, "");
		return find(keys, localPart, false);
	}

	private static void addKeys(List<String> keys, String local, String suffix) {
		keys.add(local + suffix);
		int plus = local.indexOf('+');
		if (plus > 0) {
			keys.add(local.substring(0, plus) + suffix);
		}
	}

	/**
	 * @param aliasesFirst every key's alias before any key's user; else each key's alias, then
	 *                     its user, in turn (as find(String) always did)
	 */
	private Target find(List<String> keys, String localPart, boolean aliasesFirst) throws IOException {
		if (aliasesFirst) {
			// the aliases a program gave first: they need no question to the registry, which may not be able to answer
			for (boolean useRegistry : new boolean[] { false, true }) {
				for (String k : keys) {
					Target t = findAlias(k, useRegistry);
					if (t != null) {
						return t;
					}
				}
			}
		}
		for (String k : keys) {
			Target t = aliasesFirst ? findUser(k) : findExact(k);
			if (t != null) {
				return t;
			}
		}
		if (localPart.equalsIgnoreCase("postmaster")) {
			Target pm = config.getPostmaster().equalsIgnoreCase("postmaster") ? null : findExact(config.getPostmaster());
			return pm != null ? pm : new Target("postmaster", inbox("postmaster"), null, null);
		}
		return null;
	}

	private Target findExact(String name) throws IOException {
		Target t = findAlias(name);
		return t != null ? t : findUser(name);
	}

	private Target findAlias(String name) throws IOException {
		return findAlias(name, true);
	}

	private Target findAlias(String name, boolean useRegistry) throws IOException {
		List<String> alias = config.findAliasMembers(name, useRegistry);
		return alias == null ? null : new Target(null, null, alias, null);
	}

	private Target findUser(String name) throws IOException {
		UserRegistry registry = config.getUserRegistry();
		if (registry == null) {
			return null;
		}
		String lower = name.toLowerCase(Locale.ROOT);
		// a registry that can't answer throws (UserRegistryUnavailableException, an IOException): the
		// recipient is tried again later, not refused
		// a group's name is no mailbox: findUser leaves groups out
		ParleyPrincipal p = registry.findUser(name);
		if (p == null && !lower.equals(name)) {
			p = registry.findUser(lower);
		}
		if (p == null) {
			return null;
		}
		Object param = p.getAttribute(PARAMETER_MAILDROP);
		return new Target(p.getName(), inbox(param != null ? param.toString() : p.getName()), null, forwards(p));
	}

	/** The addresses a user's mail is forwarded to, or null for none */
	private static List<String> forwards(ParleyPrincipal p) {
		Object f = p.getAttribute(DeliveryConfig.FORWARD);
		if (f == null) {
			return null;
		}
		List<String> ret = new ArrayList<>();
		for (String a : f.toString().split(";")) {
			if (!a.trim().isEmpty()) {
				ret.add(a.trim());
			}
		}
		return ret.isEmpty() ? null : ret;
	}

	FileSource inbox(String path) throws IOException {
		ArrayDeque<String> segments = new ArrayDeque<>();
		for (String s : path.replace('\\', '/').split("/")) {
			if (s.isEmpty() || s.equals(".")) {
				continue;
			}
			if (s.equals("..")) {
				segments.pollLast();
			} else {
				segments.add(s);
			}
		}
		if (segments.isEmpty()) {
			throw new IOException("Invalid maildrop path '" + path + "'");
		}
		FileSource dir = config.getMaildropRoot();
		for (String s : segments) {
			dir = dir.getChild(s);
		}
		return dir;
	}

	/**
	 * Deliver a queued message to a user's INBOX, adding Return-Path (RFC 5321
	 * section 4.4) and Delivered-To.
	 *
	 * @return the new message's UID
	 */
	public long deliver(QueueEntry entry, FileSource content, MailAddress recipient, Target target) throws IOException {
		return deliver(entry, content, recipient, target, false);
	}

	/**
	 * As {@link #deliver(QueueEntry, FileSource, MailAddress, Target)}, to the Junk mailbox when {@code junk}
	 * is true as well as when the message is quarantined.
	 */
	public long deliver(QueueEntry entry, FileSource content, MailAddress recipient, Target target, boolean junk) throws IOException {
		String header = "Return-Path: <" + (entry.from == null ? "" : entry.from.toString()) + ">\r\n"
				+ "Delivered-To: " + recipient + "\r\n";
		MailStore store = new MailStore(target.inbox, MailboxRegistry.get());
		store.init(config.isCreateDefaultMailboxes());
		try (InputStream in = new SequenceInputStream(new ByteArrayInputStream(header.getBytes(StandardCharsets.UTF_8)),
				IoUtils.buffered(content.getInputStream()))) {
			return store.deliver(in, entry.quarantine || junk).getUid();
		}
	}
}
