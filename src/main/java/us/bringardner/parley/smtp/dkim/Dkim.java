package us.bringardner.parley.smtp.dkim;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import us.bringardner.parley.files.FileSourceFactory;

import us.bringardner.parley.dns.resolve.Lookup;
import us.bringardner.parley.smtp.queue.ParleyDnsMxResolver;

/**
 * The DKIM settings of an SMTP server: the keys it signs with, one per
 * domain, and whether it verifies the signatures of incoming mail.
 * <p>
 * A message is signed with the key of its From domain, or of the closest
 * parent domain that has one (a key for example.com signs mail from
 * news.example.com, which DMARC's relaxed alignment accepts).
 */
public final class Dkim {

	/** Replaced whole by {@link #setSigners} (a reload), so a message is signed with the old keys or the new ones */
	private volatile Map<String, DkimSigner> signers = new ConcurrentHashMap<>();
	private volatile boolean verify = true;
	private volatile int maxSignatures = DkimVerifier.DEFAULT_MAX_SIGNATURES;
	private volatile DkimKeyLookup lookup;

	/** Sign mail from this signer's domain (and its subdomains) with it; replaces another key for the domain. */
	public void addSigner(DkimSigner signer) {
		signers.put(signer.getDomain(), signer);
	}

	/**
	 * Sign with these keys, in place of the ones there were, all at once.
	 *
	 * @since 2.0.0
	 */
	public void setSigners(java.util.Collection<DkimSigner> list) {
		Map<String, DkimSigner> m = new ConcurrentHashMap<>();
		for (DkimSigner s : list) {
			m.put(s.getDomain(), s);
		}
		signers = m;
		sharedFor.clear();
	}

	/** The domain whose key is shared ({@link #setShared}), or null */
	private volatile String shared;
	/** The shared key's signer for each domain it signed for */
	private final Map<String, DkimSigner> sharedFor = new ConcurrentHashMap<>();

	/**
	 * Sign mail from a local domain that has no key of its own with this domain's key (the queue
	 * setting {@code dkim.shared}): the same selector, with the local domain as the signing domain
	 * (d=), so DMARC finds it aligned. Each such domain publishes the same public key at
	 * selector._domainkey.domain; with Parley DNS it inherits that record from the primary domain's
	 * zone, so it needs no zone file of its own.
	 *
	 * @param domain a domain with a key here, or null for no shared key
	 * @since 2.0.0
	 */
	public void setShared(String domain) {
		shared = domain == null || domain.trim().isEmpty() ? null : domain.trim().toLowerCase(Locale.ROOT);
		sharedFor.clear();
	}

	/**
	 * Sign mail from a local domain that has no key of its own with the mail system's key, once that domain's record
	 * for it can be looked up. Takes the place of {@link #setShared(String)}.
	 *
	 * @param key       the signer (its domain is replaced by the local one), or null for none
	 * @param published true for a domain whose record is there
	 * @since 2.0.1
	 */
	public void setSystemKey(DkimSigner key, java.util.function.Predicate<String> published) {
		system = key == null ? null : new SystemKey(key, published);
	}

	/** The domain whose key is shared, or null @since 2.0.0 */
	public String getShared() {
		return shared;
	}

	/**
	 * The shared key's signer for a local domain (see {@link #setShared}), or null if no key is shared
	 * or the shared domain has none.
	 *
	 * @since 2.0.0
	 */
	public DkimSigner sharedSignerFor(String localDomain) {
		SystemKey own = system;
		if (own != null) {
			if (localDomain == null) {
				return null;
			}
			String d = localDomain.toLowerCase(Locale.ROOT);
			return own.published.test(d) ? own.signer.forDomain(d) : null;
		}
		String sh = shared;
		DkimSigner key = sh == null || localDomain == null ? null : signers.get(sh);
		if (key == null) {
			return null;
		}
		String d = localDomain.toLowerCase(Locale.ROOT);
		return d.equals(key.getDomain()) ? key : sharedFor.computeIfAbsent(d, key::forDomain);
	}

	private static final class SystemKey {
		final DkimSigner signer;
		final java.util.function.Predicate<String> published;

		SystemKey(DkimSigner signer, java.util.function.Predicate<String> published) {
			this.signer = signer;
			this.published = published;
		}
	}

	private volatile SystemKey system;

	public void removeSigner(String domain) {
		signers.remove(domain.toLowerCase(Locale.ROOT));
	}

	public List<DkimSigner> getSigners() {
		return Collections.unmodifiableList(new ArrayList<>(signers.values()));
	}

	/** True if any key is configured: a domain's own, or the system's (see {@link #setSystemKey}). */
	public boolean isSigning() {
		return !signers.isEmpty() || system != null;
	}

	/**
	 * The signer for mail from a domain: the domain's own key, else the
	 * closest parent domain's, else null.
	 */
	public DkimSigner signerFor(String fromDomain) {
		if (fromDomain == null) {
			return null;
		}
		String d = fromDomain.toLowerCase(Locale.ROOT);
		while (true) {
			DkimSigner s = signers.get(d);
			if (s != null) {
				return s;
			}
			int dot = d.indexOf('.');
			if (dot < 0) {
				return null;
			}
			d = d.substring(dot + 1);
		}
	}

	/** Verify the signatures of mail from clients that are not authenticated or trusted (default true). */
	public boolean isVerify() {
		return verify;
	}

	public void setVerify(boolean verify) {
		this.verify = verify;
	}

	public void setMaxSignatures(int maxSignatures) {
		this.maxSignatures = Math.max(1, maxSignatures);
	}

	/**
	 * How public keys are found. If none is set, parley-dns is used, resolving
	 * from the root servers.
	 */
	public void setLookup(DkimKeyLookup lookup) {
		this.lookup = lookup;
	}

	public DkimKeyLookup getLookup() {
		DkimKeyLookup ret = lookup;
		if (ret == null) {
			synchronized (this) {
				if (lookup == null) {
					lookup = defaultLookup();
				}
				ret = lookup;
			}
		}
		return ret;
	}

	private static DkimKeyLookup defaultLookup() {
		try {
			return ParleyDnsMxResolver.iterative()::txt;
		} catch (IOException e) {
			return Lookup::txt;
		}
	}

	/** A verifier with these settings. */
	public DkimVerifier verifier() {
		DkimVerifier v = new DkimVerifier(getLookup());
		v.setMaxSignatures(maxSignatures);
		return v;
	}

	/** Verify a message's signatures. */
	public List<DkimResult> verify(InputStream message) throws IOException {
		return verifier().verify(message);
	}

	/**
	 * Add signers from a list such as
	 * {@code example.com:mail2026:/etc/dkim/example.com.pem,example.org:s1:/etc/dkim/org.pem}
	 * (domain:selector:private key file, a path or a {@code filesource:} URL).
	 *
	 * @param headers fields to sign (comma or colon separated), or null for the defaults
	 */
	public void addSigners(String list, String headers) throws IOException, GeneralSecurityException {
		addSigners(list, headers, FileSourceFactory.getDefaultFactory());
	}

	/**
	 * As {@link #addSigners(String, String)}, with the key files read through FACTORY: each key file is a
	 * path on its file system, or a {@code filesource:} URL that names a file system of its own.
	 *
	 * @since 2.0.0
	 */
	public void addSigners(String list, String headers, FileSourceFactory factory) throws IOException, GeneralSecurityException {
		for (DkimSigner s : parseSigners(list, headers, factory)) {
			addSigner(s);
		}
	}

	/**
	 * The signers of a list as {@link #addSigners} takes it, with their keys read; nothing is used
	 * until every key is read.
	 *
	 * @since 2.0.0
	 */
	public static List<DkimSigner> parseSigners(String list, String headers) throws IOException, GeneralSecurityException {
		return parseSigners(list, headers, FileSourceFactory.getDefaultFactory());
	}

	/**
	 * As {@link #parseSigners(String, String)}, with the key files read through FACTORY: each is a path on its
	 * file system or a {@code filesource:} URL ({@link FileSourceFactory#resolve(String)}).
	 *
	 * @since 2.0.0
	 */
	public static List<DkimSigner> parseSigners(String list, String headers, FileSourceFactory factory) throws IOException, GeneralSecurityException {
		List<DkimSigner> ret = new ArrayList<>();
		for (String entry : list.split(",")) {
			String e = entry.trim();
			if (e.isEmpty()) {
				continue;
			}
			String[] p = e.split(":", 3);
			if (p.length != 3) {
				throw new IllegalArgumentException("DKIM key '" + e + "' is not domain:selector:keyfile");
			}
			DkimSigner s = new DkimSigner(p[0].trim(), p[1].trim(), DkimKeys.privateKey(factory.resolve(p[2].trim())));
			if (headers != null && !headers.trim().isEmpty()) {
				s.setHeaders(Arrays.asList(headers.trim().split("\\s*[,:]\\s*")));
			}
			ret.add(s);
		}
		return ret;
	}
}
