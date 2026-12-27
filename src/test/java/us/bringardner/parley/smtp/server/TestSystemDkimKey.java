package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.server.AdminRequest;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.smtp.dkim.DkimKeys;
import us.bringardner.parley.smtp.dkim.DkimSigner;
import us.bringardner.parley.smtp.dkim.SharedDkimKey;
import us.bringardner.parley.smtp.queue.DeliveryConfig;
import us.bringardner.parley.smtp.test.MailStoreSetup;
import us.bringardner.parley.smtp.test.TestDkim;

/** The mail system's signing key: one in the mail store, its record handed over, signing once it can be looked up. */
public class TestSystemDkimKey {

	@TempDir
	File dir;

	private String savedRoot;
	private FileSource mail;
	private final List<SmtpServer> servers = new ArrayList<>();
	private final List<FileUserRegistry> registries = new ArrayList<>();
	/** what DNS holds */
	private final Map<String, String> dns = new HashMap<>();
	/** the domains with an MX record */
	private final Set<String> mx = new HashSet<>();

	@BeforeEach
	public void setUp() throws Exception {
		savedRoot = System.getProperty("parley.mail.smtp.dataStore");
		System.setProperty("parley.mail.smtp.dataStore", new File(dir, "mail").getPath());
		mail = FileSourceFactory.getDefaultFactory().createFileSource(new File(dir, "mail").getPath());
		MailStoreSetup.setUp(mail);
	}

	@AfterEach
	public void tearDown() throws Exception {
		servers.forEach(SmtpServer::stop);
		for (FileUserRegistry r : registries) {
			r.close();
		}
		if (savedRoot == null) {
			System.clearProperty("parley.mail.smtp.dataStore");
		} else {
			System.setProperty("parley.mail.smtp.dataStore", savedRoot);
		}
	}

	private SmtpServer start(String domains) throws Exception {
		File users = new File(dir, "users" + servers.size() + ".txt");
		Files.write(users.toPath(), ("root , pw , admin\n" + domains).getBytes(StandardCharsets.UTF_8));
		FileUserRegistry registry = new FileUserRegistry();
		registry.initialize(FileSourceFactory.getDefaultFactory().createFileSource(users.getPath()));
		registries.add(registry);
		SmtpServer server = new SmtpServer(0, "t", false);
		servers.add(server);
		server.setUserRegistry(registry);
		server.setHostname("mx.test");
		// before the start: the records are looked for as soon as it runs
		server.getDkim().setLookup(TestDkim.keys(dns));
		server.setMxLookup(TestMailDnsRecords.mx(mx));
		server.start();
		for (int i = 0; i < 200 && server.getAdminRequestProducer() == null; i++) {
			Thread.sleep(20);
		}
		assertNotNull(server.getAdminRequestProducer());
		return server;
	}

	private static List<String> requests(SmtpServer server) {
		server.checkDkimRecords();
		List<String> ret = new ArrayList<>();
		for (AdminRequest r : server.getAdminRequestProducer().getRequests()) {
			assertEquals("dns.record", r.getLabel());
			if (r.getId().startsWith("dkim")) {
				ret.add(r.getDetails());
			}
		}
		return ret;
	}

	private static long keyRequests(SmtpServer server) {
		return server.getAdminRequestProducer().getRequests().stream().filter(r -> r.getId().startsWith("dkim")).count();
	}

	private String stored() throws Exception {
		try (InputStream in = mail.getChild(SharedDkimKey.DIRECTORY).getChild(SharedDkimKey.FILE).getInputStream()) {
			return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
		}
	}

	private static String value(String details) {
		return details.split("value: ")[1].split("\n")[0];
	}

	@Test
	public void aNewKeyIsSignedWithOnceItsRecordCanBeLookedUp() throws Exception {
		SmtpServer server = start("domain: a.test\ndomain: b.test\n");
		DeliveryConfig c = server.getQueue().getConfig();
		List<String> first = requests(server);
		assertEquals(1, first.size(), "one for every domain: " + first);
		assertTrue(first.get(0).matches("(?s)name: mail-[0-9a-f]{4}\\._domainkey\ntype: TXT\nvalue: v=DKIM1; k=rsa; p=.*"), first.get(0));
		assertTrue(!first.get(0).contains("domain: "), first.get(0));
		assertNull(c.dkimSignerFor("a.test"), "not before the record is there");

		String selector = first.get(0).substring("name: ".length(), first.get(0).indexOf("._domainkey"));
		dns.put(selector + "._domainkey.a.test", value(first.get(0)));
		server.getDkim().setLookup(TestDkim.keys(dns));
		// what was not found is kept for a minute: a server started now sees the record
		SmtpServer other = start("domain: a.test\ndomain: b.test\n");
		assertEquals(selector, stored().split("\n")[0].substring("selector: ".length()), "one key for both");
		List<String> later = requests(other);
		assertEquals(1, later.size(), later.toString());
		assertTrue(later.get(0).endsWith("\ndomain: b.test"), later.get(0));
		DkimSigner signer = other.getQueue().getConfig().dkimSignerFor("a.test");
		assertEquals(selector, signer.getSelector());
		assertEquals("a.test", signer.getDomain());
		assertNull(other.getQueue().getConfig().dkimSignerFor("b.test"));
	}

	@Test
	public void theRecordsAreLookedForAsSoonAsTheServerStarts() throws Exception {
		SmtpServer server = start("domain: a.test\n");
		for (int i = 0; i < 200 && keyRequests(server) == 0; i++) {
			Thread.sleep(20);
		}
		assertEquals(1, keyRequests(server), "without waiting for the next look");
	}

	@Test
	public void thePrimaryDomainsKeyBecomesTheSystems() throws Exception {
		File pem = new File(dir, "a.pem");
		Files.write(pem.toPath(), DkimKeys.toPem(DkimKeys.generate("rsa").getPrivate()).getBytes(StandardCharsets.US_ASCII));
		SmtpServer server = start("domain: a.test , dkim.selector=s1|dkim.key=" + pem.getPath() + "|primary=true\ndomain: b.test\n");
		assertTrue(stored().startsWith("selector: s1\n"), "the record published now stays good");
		String details = requests(server).get(0);
		assertTrue(details.startsWith("name: s1._domainkey\n"), details);
		assertEquals("s1", server.getQueue().getConfig().dkimSignerFor("a.test").getSelector(), "its own key signs at once");
	}

	@Test
	public void serversStartingAtOnceMakeOneKey() throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(4);
		try {
			List<Future<String>> made = new ArrayList<>();
			for (int i = 0; i < 4; i++) {
				made.add(pool.submit(() -> SharedDkimKey.open(mail, null).getRecord()));
			}
			for (Future<String> f : made) {
				assertEquals(made.get(0).get(), f.get());
			}
		} finally {
			pool.shutdownNow();
		}
	}
}
