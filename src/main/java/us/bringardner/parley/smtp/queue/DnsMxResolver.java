package us.bringardner.parley.smtp.queue;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;

import javax.naming.NameNotFoundException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import us.bringardner.parley.core.cache.ExpiringCache;
import us.bringardner.parley.io.IoUtils;

/**
 * MX lookup with the JDK's DNS provider (RFC 5321 section 5.1): MX records by
 * preference (random among equals), the domain itself when there is no MX
 * ("implicit MX"), and RFC 7505 null MX ("0 .") as a permanent failure.
 * <p>
 * The JDK's provider gives no record lifetimes, so the answers can be kept (see {@link #setCache}) for a time
 * you set: a domain's MX records for {@code expireAfter}, a domain that doesn't exist for the shorter
 * {@code notFoundExpireAfter}. A failure (a timeout, a server error) is never kept. No cache until one is set.
 */
public class DnsMxResolver implements MxResolver {

	/** The default time a domain's MX records are kept */
	public static final long DEFAULT_EXPIRE_AFTER_MILLIS = TimeUnit.MINUTES.toMillis(5);
	/** The default time a domain that doesn't exist is kept */
	public static final long DEFAULT_NOT_FOUND_EXPIRE_AFTER_MILLIS = TimeUnit.MINUTES.toMillis(1);

	/** What DNS said about a domain: its MX records, or that there is nothing to deliver to ({@link #missing}). */
	static final class Answer {
		/** (preference, host) of each MX record; empty when there are none (the implicit MX) */
		final List<String[]> mx;
		/** the reason the domain can't be delivered to (a permanent failure), or null */
		final String missing;
		/** the enhanced status code of that failure */
		final String status;

		Answer(List<String[]> mx, String status, String missing) {
			this.mx = mx;
			this.status = status;
			this.missing = missing;
		}
	}

	/** Caches shared by name (see {@link #useSharedCache}), in the whole process. */
	private static final Map<String, ExpiringCache<String, Answer>> SHARED = new HashMap<>();

	private final Random random = new Random();
	private volatile ExpiringCache<String, Answer> cache;
	private volatile long expireAfterNanos = TimeUnit.MILLISECONDS.toNanos(DEFAULT_EXPIRE_AFTER_MILLIS);
	private volatile long notFoundExpireAfterNanos = TimeUnit.MILLISECONDS.toNanos(DEFAULT_NOT_FOUND_EXPIRE_AFTER_MILLIS);

	/**
	 * Keep the answers: at most {@code maxEntries} domains, a domain's MX records for {@code expireAfterMillis} and a
	 * domain that doesn't exist for {@code notFoundExpireAfterMillis}. Replaces any cache this resolver had.
	 * {@code maxEntries} of 0 or less means no cache.
	 */
	public void setCache(int maxEntries, long expireAfterMillis, long notFoundExpireAfterMillis) {
		this.expireAfterNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, expireAfterMillis));
		this.notFoundExpireAfterNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, notFoundExpireAfterMillis));
		this.cache = maxEntries > 0 ? new ExpiringCache<>(maxEntries) : null;
	}

	/**
	 * Like {@link #setCache(int, long, long)}, with the cache that is shared under this name: the resolvers that ask
	 * for the same name use one cache (they all ask the JDK's DNS provider, so they get the same answers). The first
	 * to ask makes it with {@code maxEntries}.
	 */
	public void useSharedCache(String name, int maxEntries, long expireAfterMillis, long notFoundExpireAfterMillis) {
		if (name == null || name.isEmpty()) {
			throw new IllegalArgumentException("A shared cache needs a name");
		}
		this.expireAfterNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, expireAfterMillis));
		this.notFoundExpireAfterNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0, notFoundExpireAfterMillis));
		if (maxEntries <= 0) {
			this.cache = null;
			return;
		}
		synchronized (SHARED) {
			this.cache = SHARED.computeIfAbsent(name, k -> new ExpiringCache<>(maxEntries));
		}
	}

	/** The number of domains kept now, or -1 when there is no cache */
	public int cacheSize() {
		ExpiringCache<String, Answer> c = cache;
		return c == null ? -1 : c.size();
	}

	/** Whether the two resolvers keep their answers in the same cache (both have one) */
	public boolean sharesCacheWith(DnsMxResolver other) {
		ExpiringCache<String, Answer> c = cache;
		return c != null && other != null && c == other.cache;
	}

	/** Forget the answers kept (of this resolver's cache). */
	public void clearCache() {
		ExpiringCache<String, Answer> c = cache;
		if (c != null) {
			c.clear();
		}
	}

	/** Forget every shared cache (resolvers that hold one keep it). For tests. */
	public static void forgetSharedCaches() {
		synchronized (SHARED) {
			SHARED.clear();
		}
	}

	@Override
	public List<Route> resolve(String domain, int port) throws DeliveryException {
		if (domain.startsWith("[") && domain.endsWith("]")) {
			String literal = domain.substring(1, domain.length() - 1);
			if (literal.regionMatches(true, 0, "IPv6:", 0, 5)) {
				literal = literal.substring(5);
			}
			return List.of(new Route(literal, port));
		}
		ExpiringCache<String, Answer> kept = cache;
		Answer answer = kept == null ? ask(domain)
				: kept.get(domain.toLowerCase(java.util.Locale.ROOT), expireAfterNanos, notFoundExpireAfterNanos, k -> ask(domain),
						a -> a.missing != null);
		if (answer.missing != null) {
			throw DeliveryException.permanent(answer.status, answer.missing);
		}
		List<String[]> mx = new ArrayList<>(answer.mx);
		if (mx.isEmpty()) {
			// implicit MX: the domain's own address (RFC 5321 section 5.1)
			return List.of(new Route(domain, port));
		}
		if (mx.size() == 1 && (mx.get(0)[1].equals(".") || mx.get(0)[1].isEmpty())) {
			throw DeliveryException.permanent("5.1.10", "The domain " + domain + " accepts no mail (null MX)");
		}
		Collections.shuffle(mx, random);
		mx.sort((x, y) -> Integer.compare(Integer.parseInt(x[0]), Integer.parseInt(y[0])));
		List<Route> ret = new ArrayList<>();
		for (String[] m : mx) {
			String host = m[1].endsWith(".") ? m[1].substring(0, m[1].length() - 1) : m[1];
			if (!host.isEmpty()) {
				ret.add(new Route(host, port));
			}
		}
		return ret;
	}

	/**
	 * Ask the DNS: a domain's MX records, or why it can't be delivered to (kept apart so the cache can keep both);
	 * a failure to ask is a temporary {@link DeliveryException}, and is never kept.
	 */
	Answer ask(String domain) throws DeliveryException {
		List<String[]> mx = new ArrayList<>();
		Hashtable<String, String> env = new Hashtable<>();
		env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
		env.put("java.naming.provider.url", "dns:");
		env.put("com.sun.jndi.dns.timeout.initial", "3000");
		env.put("com.sun.jndi.dns.timeout.retries", "3");
		DirContext ctx = null;
		try {
			ctx = new InitialDirContext(env);
			Attributes attrs = ctx.getAttributes(domain + ".", new String[] {"MX"});
			Attribute a = attrs.get("MX");
			if (a != null) {
				NamingEnumeration<?> e = a.getAll();
				while (e.hasMore()) {
					String[] p = e.next().toString().trim().split("\\s+");
					if (p.length == 2) {
						mx.add(p);
					}
				}
			}
		} catch (NameNotFoundException e) {
			return new Answer(List.of(), "5.1.2", "The domain " + domain + " doesn't exist");
		} catch (NamingException e) {
			throw DeliveryException.temporary("4.4.3", "DNS lookup of " + domain + " failed: " + e.getMessage());
		} finally {
			if (ctx != null) {
				//  DirContext isn't AutoCloseable (it's older); the method reference adapts it
				IoUtils.closeQuietly(ctx::close);
			}
		}
		if (mx.isEmpty()) {
			try {
				InetAddress.getAllByName(domain);
			} catch (UnknownHostException e) {
				return new Answer(List.of(), "5.1.2", "The domain " + domain + " has no MX or address record");
			}
		}
		return new Answer(mx, null, null);
	}
}
