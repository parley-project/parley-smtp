package us.bringardner.parley.smtp.dkim;

import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import us.bringardner.parley.dns.resolve.LookupResult;

/**
 * Whether the shared key's record can be looked up for a domain. An answer is kept: a found record for an hour, a
 * missing one for a minute. When DNS can't answer, what was known stays.
 *
 * @since 2.0.1
 */
public final class DkimPublication {

	private static final long FOUND = 60 * 60 * 1000;
	private static final long MISSING = 60 * 1000;

	private static final class State {
		final boolean published;
		final long until;

		State(boolean published, long until) {
			this.published = published;
			this.until = until;
		}
	}

	private final SharedDkimKey key;
	private final Supplier<DkimKeyLookup> lookup;
	private final Map<String, State> states = new ConcurrentHashMap<>();

	public DkimPublication(SharedDkimKey key, Supplier<DkimKeyLookup> lookup) {
		this.key = key;
		this.lookup = lookup;
	}

	public SharedDkimKey getKey() {
		return key;
	}

	/** @return true if the record is there, looking it up when what is known is old */
	public boolean isPublished(String domain) {
		String d = domain.toLowerCase(Locale.ROOT);
		State s = states.get(d);
		long now = System.currentTimeMillis();
		if (s != null && now < s.until) {
			return s.published;
		}
		boolean known = s != null && s.published;
		boolean published;
		try {
			LookupResult<String> r = lookup.get().txt(key.getSelector() + "._domainkey." + d);
			if (r.isTempFail()) {
				states.put(d, new State(known, now + MISSING));
				return known;
			}
			published = r.isOk() && r.getValues().stream().anyMatch(this::isOurs);
		} catch (RuntimeException e) {
			states.put(d, new State(known, now + MISSING));
			return known;
		}
		states.put(d, new State(published, now + (published ? FOUND : MISSING)));
		return published;
	}

	/** @return what was last found, without looking anything up: null if the domain was never checked */
	public Boolean known(String domain) {
		State s = states.get(domain.toLowerCase(Locale.ROOT));
		return s == null ? null : s.published;
	}

	/** Look again at the next question */
	public void forget() {
		states.clear();
	}

	/** the record holds this key's public half */
	private boolean isOurs(String txt) {
		return publicPart(txt).equals(publicPart(key.getRecord()));
	}

	private static String publicPart(String record) {
		for (String tag : record.split(";")) {
			String t = tag.trim();
			if (t.startsWith("p=")) {
				return t.substring(2).replaceAll("\\s", "");
			}
		}
		return "";
	}
}
