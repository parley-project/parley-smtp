package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNotSame;

import java.net.InetAddress;
import java.util.List;
import java.util.Properties;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.dns.resolve.Cache;
import us.bringardner.parley.smtp.queue.DnsMxResolver;
import us.bringardner.parley.smtp.queue.ParleyDnsMxResolver;

/**
 * The cache of the forwarders' answers is set for each server ({@code dnsCache.maxEntries}, {@code dnsCache.share}):
 * a server's own setting wins over the queue's, and the servers that name the same share use one cache.
 */
public class TestDnsCacheSettings {

	private static final String[] NAMES = { "smtp", "submission", "submissions" };
	private static final String[] KEYS = { "maxEntries", "share" };
	private static final String[] MX_KEYS = { "maxEntries", "share", "expireAfter", "notFoundExpireAfter" };

	@BeforeEach
	@AfterEach
	public void clean() {
		for (String n : NAMES) {
			for (String k : KEYS) {
				System.clearProperty("parley.mail." + n + ".dnsCache." + k);
			}
			for (String k : MX_KEYS) {
				System.clearProperty("parley.mail." + n + ".mxCache." + k);
			}
		}
		ParleyDnsMxResolver.forgetSharedCaches();
	}

	private static ParleyDnsMxResolver resolver() {
		return new ParleyDnsMxResolver(List.of(InetAddress.getLoopbackAddress()));
	}

	/** The cache that the server named sets up for a resolver, or null */
	private static Cache cacheOf(SmtpServer server, Properties queue) {
		ParleyDnsMxResolver r = resolver();
		server.setUpDnsCache(r, queue);
		return r.getCache();
	}

	@Test
	public void testEachServerHasItsOwnCacheUnlessToldOtherwise() {
		SmtpServer smtp = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		SmtpServer submission = new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX);
		Cache a = cacheOf(smtp, new Properties());
		Cache b = cacheOf(submission, new Properties());
		assertNotNull(a);
		assertNotNull(b);
		assertNotSame(a, b, "private by default");
		assertEquals(Cache.getDefaultMaxEntries(), a.getMaxEntries());
	}

	@Test
	public void testEachServerCanHaveACacheOrNot() {
		System.setProperty("parley.mail.smtp.dnsCache.maxEntries", "0");
		System.setProperty("parley.mail.submission.dnsCache.maxEntries", "50");
		SmtpServer smtp = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		SmtpServer submission = new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX);
		SmtpServer submissions = new SmtpServer(SmtpServer.SUBMISSIONS_PORT, SmtpServer.SMTP_NAME, true, SmtpServer.SUBMISSIONS_PREFIX);
		assertNull(cacheOf(smtp, new Properties()), "0 is no cache");
		assertEquals(50, cacheOf(submission, new Properties()).getMaxEntries(), "its own setting");
		// a server reads only its own prefix: the secure submission server has no setting, so the default
		assertEquals(Cache.getDefaultMaxEntries(), cacheOf(submissions, new Properties()).getMaxEntries());
	}

	@Test
	public void testServersThatNameTheSameShareShareOneCache() {
		System.setProperty("parley.mail.smtp.dnsCache.share", "mail");
		System.setProperty("parley.mail.submission.dnsCache.share", "mail");
		System.setProperty("parley.mail.submissions.dnsCache.share", "mail");
		SmtpServer smtp = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		SmtpServer submission = new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX);
		SmtpServer submissions = new SmtpServer(SmtpServer.SUBMISSIONS_PORT, SmtpServer.SMTP_NAME, true, SmtpServer.SUBMISSIONS_PREFIX);
		Cache a = cacheOf(smtp, new Properties());
		assertSame(a, cacheOf(submission, new Properties()), "the servers that name the same share");
		assertSame(a, cacheOf(submissions, new Properties()));

		// a server that names another share has another cache
		System.setProperty("parley.mail.submissions.dnsCache.share", "other");
		assertNotSame(a, cacheOf(submissions, new Properties()));
	}

	@Test
	public void testTheQueueSettingsApplyWhenTheServerHasNone() {
		Properties queue = new Properties();
		queue.setProperty("dnsCache.maxEntries", "0");
		SmtpServer smtp = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		assertNull(cacheOf(smtp, queue));

		// the server's own setting wins
		System.setProperty("parley.mail.smtp.dnsCache.maxEntries", "20");
		assertEquals(20, cacheOf(smtp, queue).getMaxEntries());

		// a queue's share, without a server's
		System.clearProperty("parley.mail.smtp.dnsCache.maxEntries");
		queue.setProperty("dnsCache.maxEntries", "30");
		queue.setProperty("dnsCache.share", "q");
		Cache a = cacheOf(smtp, queue);
		assertSame(a, cacheOf(new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX), queue));
	}

	@Test
	public void testANumberThatIsNotOneUsesTheDefault() {
		System.setProperty("parley.mail.smtp.dnsCache.maxEntries", "lots");
		assertEquals(Cache.getDefaultMaxEntries(), cacheOf(new SmtpServer(0, SmtpServer.SMTP_NAME, false), new Properties()).getMaxEntries());
	}

	// ------------------------------------------------------------------ the JDK resolver's MX cache

	private static DnsMxResolver mxCacheOf(SmtpServer server, Properties queue) {
		DnsMxResolver r = new DnsMxResolver();
		server.setUpMxCache(r, queue);
		return r;
	}

	@Test
	public void testTheMxCacheIsOnByDefaultAndPrivate() {
		DnsMxResolver a = mxCacheOf(new SmtpServer(0, SmtpServer.SMTP_NAME, false), new Properties());
		DnsMxResolver b = mxCacheOf(new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX), new Properties());
		assertEquals(0, a.cacheSize(), "a cache, empty");
		assertEquals(0, b.cacheSize());
		assertFalse(a.sharesCacheWith(b), "private by default");
	}

	@Test
	public void testEachServerCanHaveAnMxCacheOrNotAndTheyCanShareOne() {
		System.setProperty("parley.mail.smtp.mxCache.maxEntries", "0");
		System.setProperty("parley.mail.submission.mxCache.maxEntries", "50");
		System.setProperty("parley.mail.submission.mxCache.share", "mail");
		System.setProperty("parley.mail.submissions.mxCache.share", "mail");
		// (the secure submission server takes the relay's 0 unless it has its own size)
		System.setProperty("parley.mail.submissions.mxCache.maxEntries", "50");
		DnsMxResolver smtp = mxCacheOf(new SmtpServer(0, SmtpServer.SMTP_NAME, false), new Properties());
		DnsMxResolver submission = mxCacheOf(new SmtpServer(SmtpServer.SUBMISSION_PORT, SmtpServer.SMTP_NAME, false, SmtpServer.SUBMISSION_PREFIX), new Properties());
		DnsMxResolver submissions = mxCacheOf(new SmtpServer(SmtpServer.SUBMISSIONS_PORT, SmtpServer.SMTP_NAME, true, SmtpServer.SUBMISSIONS_PREFIX), new Properties());
		assertEquals(-1, smtp.cacheSize(), "0 is no cache");
		assertEquals(0, submission.cacheSize());
		assertTrue(submission.sharesCacheWith(submissions), "the same share");
		assertFalse(submission.sharesCacheWith(smtp));
	}

	@Test
	public void testTheQueueSettingsApplyToTheMxCacheWhenTheServerHasNone() {
		Properties queue = new Properties();
		queue.setProperty("mxCache.maxEntries", "0");
		SmtpServer smtp = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		assertEquals(-1, mxCacheOf(smtp, queue).cacheSize());
		System.setProperty("parley.mail.smtp.mxCache.maxEntries", "5");
		assertEquals(0, mxCacheOf(smtp, queue).cacheSize(), "the server's own setting wins");
		// a duration that isn't one, and a number that isn't one, use the defaults
		System.setProperty("parley.mail.smtp.mxCache.expireAfter", "soon");
		System.setProperty("parley.mail.smtp.mxCache.maxEntries", "lots");
		assertEquals(0, mxCacheOf(smtp, new Properties()).cacheSize());
	}
}
