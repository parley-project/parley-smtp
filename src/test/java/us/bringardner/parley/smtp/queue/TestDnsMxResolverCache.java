package us.bringardner.parley.smtp.queue;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The cache of the JDK resolver's MX answers. The DNS itself is replaced by a subclass that answers from a table and
 * counts how often it is asked.
 */
public class TestDnsMxResolverCache {

	/** Asks a table instead of the DNS */
	private static class Fake extends DnsMxResolver {
		final Map<String, Answer> table = new HashMap<>();
		int asks;
		boolean failing;

		@Override
		Answer ask(String domain) throws DeliveryException {
			asks++;
			if (failing) {
				throw DeliveryException.temporary("4.4.3", "DNS lookup of " + domain + " failed");
			}
			Answer a = table.get(domain.toLowerCase());
			return a != null ? a : new Answer(List.of(), "5.1.2", "The domain " + domain + " doesn't exist");
		}

		Fake mx(String domain, String... prefAndHost) {
			List<String[]> mx = new java.util.ArrayList<>();
			for (int i = 0; i < prefAndHost.length; i += 2) {
				mx.add(new String[] { prefAndHost[i], prefAndHost[i + 1] });
			}
			table.put(domain, new Answer(mx, null, null));
			return this;
		}
	}

	@AfterEach
	public void forget() {
		DnsMxResolver.forgetSharedCaches();
	}

	@Test
	public void testWithoutACacheEveryLookupAsks() throws Exception {
		Fake r = new Fake().mx("example.com", "10", "mx.example.com.");
		r.resolve("example.com", 25);
		r.resolve("example.com", 25);
		assertEquals(2, r.asks);
		assertEquals(-1, r.cacheSize());
	}

	@Test
	public void testAnAnswerIsKeptAndStillSortedByPreference() throws Exception {
		Fake r = new Fake().mx("example.com", "20", "b.example.com.", "10", "a.example.com.");
		r.setCache(10, 60000, 60000);
		for (int i = 0; i < 3; i++) {
			List<MxResolver.Route> routes = r.resolve("example.com", 25);
			assertEquals("a.example.com", routes.get(0).host);
			assertEquals("b.example.com", routes.get(1).host);
		}
		assertEquals(1, r.asks);
		assertEquals(1, r.cacheSize());
		r.resolve("EXAMPLE.com", 25);
		assertEquals(1, r.asks, "a domain's case doesn't matter");
		r.clearCache();
		r.resolve("example.com", 25);
		assertEquals(2, r.asks, "asked again after the cache is cleared");
	}

	@Test
	public void testADomainWithNoMxIsItsOwnRouteAndKept() throws Exception {
		Fake r = new Fake().mx("implicit.test");
		r.setCache(10, 60000, 60000);
		assertEquals("implicit.test", r.resolve("implicit.test", 25).get(0).host);
		assertEquals("implicit.test", r.resolve("implicit.test", 25).get(0).host);
		assertEquals(1, r.asks);
	}

	@Test
	public void testADomainThatDoesNotExistIsKeptShortAndStaysPermanent() throws Exception {
		Fake r = new Fake();
		r.setCache(10, 60000, 50);
		DeliveryException first = assertThrows(DeliveryException.class, () -> r.resolve("nope.test", 25));
		DeliveryException again = assertThrows(DeliveryException.class, () -> r.resolve("nope.test", 25));
		assertTrue(first.isPermanent() && again.isPermanent());
		assertEquals(1, r.asks, "kept");
		Thread.sleep(120);
		assertThrows(DeliveryException.class, () -> r.resolve("nope.test", 25));
		assertEquals(2, r.asks, "a not-found answer is kept for its own, shorter time");
	}

	@Test
	public void testAFailureIsNeverKept() throws Exception {
		Fake r = new Fake().mx("example.com", "10", "mx.example.com.");
		r.setCache(10, 60000, 60000);
		r.failing = true;
		DeliveryException e = assertThrows(DeliveryException.class, () -> r.resolve("example.com", 25));
		assertFalse(e.isPermanent());
		assertThrows(DeliveryException.class, () -> r.resolve("example.com", 25));
		assertEquals(2, r.asks);
		assertEquals(0, r.cacheSize(), "nothing is kept for a failure");
		r.failing = false;
		r.resolve("example.com", 25);
		r.resolve("example.com", 25);
		assertEquals(3, r.asks);
	}

	@Test
	public void testNothingIsKeptWithoutTime() throws Exception {
		Fake r = new Fake().mx("example.com", "10", "mx.example.com.");
		r.setCache(10, 0, 0);
		r.resolve("example.com", 25);
		r.resolve("example.com", 25);
		assertEquals(2, r.asks);
	}

	@Test
	public void testZeroEntriesIsNoCacheAndTheSizeIsBounded() throws Exception {
		Fake r = new Fake().mx("a.test", "10", "m.a.test.").mx("b.test", "10", "m.b.test.");
		r.setCache(0, 60000, 60000);
		assertEquals(-1, r.cacheSize());
		r.setCache(1, 60000, 60000);
		r.resolve("a.test", 25);
		r.resolve("b.test", 25);
		assertEquals(1, r.cacheSize(), "the least recently used goes");
	}

	@Test
	public void testSharedCachesAreFoundByName() throws Exception {
		Fake one = new Fake().mx("example.com", "10", "mx.example.com.");
		Fake two = new Fake().mx("example.com", "10", "mx.example.com.");
		Fake other = new Fake().mx("example.com", "10", "mx.example.com.");
		one.useSharedCache("mail", 10, 60000, 60000);
		two.useSharedCache("mail", 500, 60000, 60000);
		other.useSharedCache("other", 10, 60000, 60000);
		assertTrue(one.sharesCacheWith(two));
		assertFalse(one.sharesCacheWith(other));
		one.resolve("example.com", 25);
		two.resolve("example.com", 25);
		assertEquals(1, one.asks);
		assertEquals(0, two.asks, "the second answers from what the first kept");
		assertFalse(new Fake().sharesCacheWith(new Fake()), "no cache is shared with no cache");
		assertThrows(IllegalArgumentException.class, () -> one.useSharedCache("", 10, 1, 1));
	}
}
