package us.bringardner.parley.smtp.server;

import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Supplier;

import us.bringardner.parley.dns.RR;
import us.bringardner.parley.dns.resolve.LookupResult;
import us.bringardner.parley.net.server.AdminRequest;
import us.bringardner.parley.smtp.dkim.DkimKeyLookup;

/**
 * The DNS records a mail domain needs besides its DKIM key: MX, SPF and DMARC. One that can't be found is handed over
 * as an admin request (label {@code dns.record}). A record that is there is left alone, whatever it says: only a person
 * knows whether it is right. An answer is kept, a found record for an hour and a missing one for a minute; when DNS
 * can't answer, what was known stays.
 *
 * @since 2.0.1
 */
class MailDnsRecords {

	private static final long FOUND = 60 * 60 * 1000;
	private static final long MISSING = 60 * 1000;

	private static class State {
		final Boolean published;
		final long until;

		State(Boolean published, long until) {
			this.published = published;
			this.until = until;
		}
	}

	/** One record a domain needs */
	private enum Record {
		MX("MX", "@", "MX"), SPF("TXT", "@", "SPF"), DMARC("TXT", "_dmarc", "DMARC");

		final String type;
		final String name;
		final String title;

		Record(String type, String name, String title) {
			this.type = type;
			this.name = name;
			this.title = title;
		}
	}

	private final Supplier<DkimKeyLookup> txt;
	private final Supplier<Function<String, LookupResult<RR>>> mx;
	private final Supplier<String> hostname;
	private final Map<String, State> states = new ConcurrentHashMap<>();

	/**
	 * @param txt      finds TXT records
	 * @param mx       finds MX records
	 * @param hostname the mail server's name, which the MX record gives
	 */
	MailDnsRecords(Supplier<DkimKeyLookup> txt, Supplier<Function<String, LookupResult<RR>>> mx, Supplier<String> hostname) {
		this.txt = txt;
		this.mx = mx;
		this.hostname = hostname;
	}

	/** Look up the domain's records, those whose answer is old */
	void check(String domain) {
		String d = ascii(domain);
		for (Record r : Record.values()) {
			String key = r + " " + d;
			State s = states.get(key);
			long now = System.currentTimeMillis();
			if (s != null && now < s.until) {
				continue;
			}
			Boolean published;
			try {
				published = lookUp(r, d);
			} catch (RuntimeException e) {
				published = null;
			}
			if (published == null) {
				states.put(key, new State(s == null ? null : s.published, now + MISSING));
			} else {
				states.put(key, new State(published, now + (published ? FOUND : MISSING)));
			}
		}
	}

	/** @return whether the record is there, or null when DNS can't say */
	private Boolean lookUp(Record r, String domain) {
		if (r == Record.MX) {
			LookupResult<RR> found = mx.get().apply(domain);
			return found.isTempFail() ? null : found.isOk() && !found.getValues().isEmpty();
		}
		LookupResult<String> found = txt.get().txt(r == Record.DMARC ? "_dmarc." + domain : domain);
		if (found.isTempFail()) {
			return null;
		}
		String version = r == Record.SPF ? "v=spf1" : "v=dmarc1";
		return found.isOk() && found.getValues().stream().anyMatch(v -> hasVersion(v, version));
	}

	private static boolean hasVersion(String text, String version) {
		String t = text.trim().toLowerCase(Locale.ROOT);
		if (!t.startsWith(version)) {
			return false;
		}
		return t.length() == version.length() || t.charAt(version.length()) == ' ' || t.charAt(version.length()) == ';';
	}

	/** @return a request for each record of the domains that was looked for and not found */
	List<AdminRequest> requests(List<String> domains) {
		List<AdminRequest> ret = new ArrayList<>();
		for (String domain : domains) {
			String d = ascii(domain);
			for (Record r : Record.values()) {
				State s = states.get(r + " " + d);
				if (s == null || !Boolean.FALSE.equals(s.published)) {
					continue;
				}
				String details = "name: " + r.name + "\ntype: " + r.type + "\nvalue: " + value(r, d) + "\ndomain: " + d;
				ret.add(new AdminRequest(r.title.toLowerCase(Locale.ROOT) + " " + d, "dns.record",
						"Publish the " + r.title + " record for " + d, details));
			}
		}
		return ret;
	}

	private String value(Record r, String domain) {
		switch (r) {
		case MX:
			String host = hostname.get();
			return "10 " + host + (host.endsWith(".") ? "" : ".");
		case SPF:
			return "v=spf1 mx -all";
		default:
			return "v=DMARC1; p=none; rua=mailto:postmaster@" + domain;
		}
	}

	private static String ascii(String domain) {
		String d = domain.trim().toLowerCase(Locale.ROOT);
		try {
			return IDN.toASCII(d, IDN.ALLOW_UNASSIGNED);
		} catch (IllegalArgumentException e) {
			return d;
		}
	}
}
