/**
 * Copyright 2026 Tony Bringardner
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 */
package us.bringardner.parley.smtp.abuse;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import us.bringardner.parley.smtp.MailAddress;

/**
 * A user's or a domain's allow and deny list: who may send to them, kept as one attribute
 * ({@link #ATTRIBUTE}) of the user or the domain in the user registry.
 * <p>
 * An entry is an action and a value, written {@code allow 192.0.2.0/24}. The action is
 * <ul>
 * <li>{@code allow}: exempts the mail from the checks made after the recipient is known: the
 * limits on the client's address and the scanner. An <em>IP</em> entry also overrides a failed SPF, DKIM or
 * DMARC check; a sender or domain entry never does, because anyone can claim to be that sender;</li>
 * <li>{@code deny}: refuses the recipient (550 5.7.1);</li>
 * <li>{@code junk}: accepts the mail and delivers it to the recipient's Junk mailbox.</li>
 * </ul>
 * The value is told from its form: an address or CIDR network ({@code 192.0.2.0/24}, {@code 2001:db8::/32}),
 * the envelope sender's address ({@code spammer@example.org}) or the envelope sender's domain with its
 * subdomains ({@code example.org}). Entries are separated by {@code ;} in the attribute.
 * <p>
 * In one list a {@code deny} beats a {@code junk}, which beats an {@code allow}. A user's list
 * beats a domain's: the domain's list is looked at only when none of the user's entries match
 * ({@link #decide}).
 *
 * @since 2.0.1
 */
public final class AccessList {

	/** The attribute of a user or a domain that holds its list */
	public static final String ATTRIBUTE = "accessList";

	/** The most entries in one list, so a list can't grow without end */
	public static final int MAX_ENTRIES = 200;

	/** The longest value of one entry */
	public static final int MAX_VALUE = 254;

	public enum Action {
		ALLOW, DENY, JUNK;

		/** The word in the attribute */
		public String word() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	/** What an entry's value names */
	public enum Kind {
		/** a client's address or CIDR network */
		IP,
		/** the envelope sender's address */
		SENDER,
		/** the envelope sender's domain and its subdomains */
		DOMAIN
	}

	/** What the lists say about one message from one client to one recipient. */
	public static final class Decision {
		/** nothing matched */
		public static final Decision NONE = new Decision(null, false);

		private final Action action;
		private final boolean ip;

		Decision(Action action, boolean ip) {
			this.action = action;
			this.ip = ip;
		}

		/** @return what to do, or null when no entry matched */
		public Action getAction() {
			return action;
		}

		public boolean isDeny() {
			return action == Action.DENY;
		}

		public boolean isJunk() {
			return action == Action.JUNK;
		}

		public boolean isAllow() {
			return action == Action.ALLOW;
		}

		/** @return true when an allow entry for the client's address matched: it may override a failed authentication too */
		public boolean isAllowedByAddress() {
			return action == Action.ALLOW && ip;
		}

		@Override
		public String toString() {
			return action == null ? "none" : action.word() + (ip ? " (address)" : "");
		}
	}

	/** One entry of a list. */
	public static final class Entry {
		private final Action action;
		private final Kind kind;
		private final String value;
		private final byte[] network; // the address of an IP entry
		private final int prefix; // its prefix length in bits

		private Entry(Action action, Kind kind, String value, byte[] network, int prefix) {
			this.action = action;
			this.kind = kind;
			this.value = value;
			this.network = network;
			this.prefix = prefix;
		}

		public Action getAction() {
			return action;
		}

		public Kind getKind() {
			return kind;
		}

		/** @return the value, in the form it is kept: lower case, a network without host bits */
		public String getValue() {
			return value;
		}

		boolean matches(InetAddress client, MailAddress sender) {
			switch (kind) {
			case IP:
				return client != null && inNetwork(client);
			case SENDER:
				return sender != null && !sender.isAddressLiteral() && sender.toString().toLowerCase(Locale.ROOT).equals(value);
			default:
				if (sender == null || sender.isAddressLiteral()) {
					return false;
				}
				String d = sender.getAsciiDomain().toLowerCase(Locale.ROOT);
				return d.equals(value) || d.endsWith("." + value);
			}
		}

		private boolean inNetwork(InetAddress client) {
			byte[] a = client.getAddress();
			if (a.length != network.length) {
				return false;
			}
			int full = prefix / 8;
			for (int i = 0; i < full; i++) {
				if (a[i] != network[i]) {
					return false;
				}
			}
			int rest = prefix % 8;
			if (rest == 0) {
				return true;
			}
			int mask = (0xff << (8 - rest)) & 0xff;
			return (a[full] & mask) == (network[full] & mask);
		}

		/** @return the entry as it is kept, {@code deny example.org} */
		@Override
		public String toString() {
			return action.word() + " " + value;
		}
	}

	private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?");
	private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(/\\d{1,3})?");
	private static final Pattern DOMAIN = Pattern.compile("[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*");
	private static final Pattern LOCAL = Pattern.compile("[A-Za-z0-9.!#$%&'*+/?^_`{}~-]{1,64}");

	private final List<Entry> entries;

	private AccessList(List<Entry> entries) {
		this.entries = Collections.unmodifiableList(entries);
	}

	/** @return an empty list */
	public static AccessList empty() {
		return new AccessList(new ArrayList<>());
	}

	/** @return the entries, in the order they were written */
	public List<Entry> getEntries() {
		return entries;
	}

	public boolean isEmpty() {
		return entries.isEmpty();
	}

	/**
	 * Read an entry such as {@code deny spammer@example.org}.
	 *
	 * @throws IllegalArgumentException if the text isn't an action and a value of one of the forms
	 */
	public static Entry parseEntry(String text) {
		String t = text == null ? "" : text.trim();
		int space = t.indexOf(' ');
		if (space <= 0) {
			throw new IllegalArgumentException("'" + t + "' is not allow, deny or junk, and a value");
		}
		Action action;
		try {
			action = Action.valueOf(t.substring(0, space).toUpperCase(Locale.ROOT));
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("'" + t.substring(0, space) + "' is not allow, deny or junk");
		}
		String v = t.substring(space + 1).trim();
		if (v.isEmpty() || v.length() > MAX_VALUE) {
			throw new IllegalArgumentException("The value of '" + t + "' is empty or too long");
		}
		if (IPV4.matcher(v).matches() || IPV6.matcher(v).matches()) {
			return network(action, v);
		}
		int at = v.indexOf('@');
		if (at >= 0) {
			String local = v.substring(0, at);
			String domain = v.substring(at + 1);
			if (!LOCAL.matcher(local).matches() || !DOMAIN.matcher(domain).matches()) {
				throw new IllegalArgumentException("'" + v + "' is not a mail address");
			}
			return new Entry(action, Kind.SENDER, (local + "@" + domain).toLowerCase(Locale.ROOT), null, 0);
		}
		if (!DOMAIN.matcher(v).matches()) {
			throw new IllegalArgumentException("'" + v + "' is not an address, a network, a mail address or a domain");
		}
		return new Entry(action, Kind.DOMAIN, v.toLowerCase(Locale.ROOT), null, 0);
	}

	private static Entry network(Action action, String v) {
		String addr = v;
		int slash = v.indexOf('/');
		Integer bits = null;
		if (slash >= 0) {
			addr = v.substring(0, slash);
			bits = Integer.valueOf(v.substring(slash + 1));
		}
		InetAddress ip;
		try {
			// the text is only digits, dots and colons (checked by the caller), so nothing is looked up
			ip = InetAddress.getByName(addr);
		} catch (UnknownHostException e) {
			throw new IllegalArgumentException("'" + v + "' is not an address");
		}
		byte[] b = ip.getAddress();
		int max = b.length * 8;
		int prefix = bits == null ? max : bits;
		if (prefix < 0 || prefix > max) {
			throw new IllegalArgumentException("'" + v + "': the prefix must be 0 to " + max);
		}
		// leave out the host bits, so the same network is always written the same way
		byte[] net = b.clone();
		for (int i = 0; i < net.length; i++) {
			int keep = Math.max(0, Math.min(8, prefix - i * 8));
			net[i] = (byte) (net[i] & ((0xff << (8 - keep)) & 0xff));
		}
		String text;
		try {
			text = InetAddress.getByAddress(net).getHostAddress();
		} catch (UnknownHostException e) {
			throw new IllegalArgumentException("'" + v + "' is not an address");
		}
		return new Entry(action, Kind.IP, bits == null ? text : text + "/" + prefix, net, prefix);
	}

	/**
	 * Read a list from its attribute; an entry that can't be read is left out (a list made by hand
	 * must not stop mail), use {@link #parseStrict} to check what is written.
	 *
	 * @param attribute the attribute's value, or null for an empty list
	 */
	public static AccessList parse(Object attribute) {
		List<Entry> ret = new ArrayList<>();
		if (attribute != null) {
			for (String part : attribute.toString().split(";")) {
				if (part.trim().isEmpty() || ret.size() >= MAX_ENTRIES) {
					continue;
				}
				try {
					ret.add(parseEntry(part));
				} catch (IllegalArgumentException e) {
					// not an entry: no effect
				}
			}
		}
		return new AccessList(ret);
	}

	/**
	 * Make a list from the entries a person typed, one text each.
	 *
	 * @throws IllegalArgumentException if an entry can't be read or there are more than {@value #MAX_ENTRIES}
	 */
	public static AccessList parseStrict(Iterable<String> texts) {
		List<Entry> ret = new ArrayList<>();
		for (String text : texts) {
			if (text == null || text.trim().isEmpty()) {
				continue;
			}
			Entry e = parseEntry(text);
			boolean dup = false;
			for (Entry x : ret) {
				dup |= x.toString().equals(e.toString());
			}
			if (!dup) {
				ret.add(e);
			}
		}
		if (ret.size() > MAX_ENTRIES) {
			throw new IllegalArgumentException("At most " + MAX_ENTRIES + " entries in a list");
		}
		return new AccessList(ret);
	}

	/** @return the attribute's value, null for an empty list (the attribute is taken away) */
	public String toAttribute() {
		if (entries.isEmpty()) {
			return null;
		}
		StringBuilder sb = new StringBuilder();
		for (Entry e : entries) {
			if (sb.length() > 0) {
				sb.append(';');
			}
			sb.append(e);
		}
		return sb.toString();
	}

	/** @return the entries as the texts a person edits */
	public List<String> toTexts() {
		List<String> ret = new ArrayList<>();
		for (Entry e : entries) {
			ret.add(e.toString());
		}
		return ret;
	}

	/**
	 * What this list says about the message: a deny beats a junk, which beats an allow.
	 *
	 * @param client the connecting client's address
	 * @param sender the envelope sender, null for the empty one
	 */
	public Decision evaluate(InetAddress client, MailAddress sender) {
		Action best = null;
		boolean byAddress = false;
		for (Entry e : entries) {
			if (!e.matches(client, sender)) {
				continue;
			}
			if (best == null || rank(e.action) > rank(best)) {
				best = e.action;
				byAddress = false;
			}
			if (e.action == Action.ALLOW && best == Action.ALLOW && e.kind == Kind.IP) {
				byAddress = true;
			}
		}
		return best == null ? Decision.NONE : new Decision(best, byAddress);
	}

	private static int rank(Action a) {
		return a == Action.DENY ? 2 : a == Action.JUNK ? 1 : 0;
	}

	/**
	 * The user's list when any entry of it matches, else the domain's.
	 *
	 * @param user the recipient's list, null for none
	 * @param domain the recipient's domain's list, null for none
	 */
	public static Decision decide(AccessList user, AccessList domain, InetAddress client, MailAddress sender) {
		if (user != null) {
			Decision d = user.evaluate(client, sender);
			if (d.getAction() != null) {
				return d;
			}
		}
		return domain == null ? Decision.NONE : domain.evaluate(client, sender);
	}
}
