package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.File;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Some settings can be set once for all the mail servers, as {@code parley.mail.<name>}; a server's own value wins.
 */
public class TestSharedSettingNames {

	private static final String[] NAMES = { "dataStore", "sharedStore", "hostname", "keyStoreName", "keyStorePassword",
			"keyStoreType", "maxRecipients" };

	@TempDir
	File dir;

	private final Map<String, String> saved = new HashMap<>();

	@BeforeEach
	public void setUp() {
		for (String n : NAMES) {
			for (String prefix : new String[] { "parley.mail.", "parley.mail.smtp." }) {
				saved.put(prefix + n, System.getProperty(prefix + n));
				System.clearProperty(prefix + n);
			}
		}
	}

	@AfterEach
	public void restore() {
		saved.forEach((n, v) -> {
			if (v == null) {
				System.clearProperty(n);
			} else {
				System.setProperty(n, v);
			}
		});
	}

	@Test
	public void theSharedValueIsUsedWhenTheServerHasNone() {
		String store = new File(dir, "shared").getPath();
		System.setProperty("parley.mail.dataStore", store);
		System.setProperty("parley.mail.sharedStore", "cluster");
		System.setProperty("parley.mail.hostname", "mail.shared.example");
		System.setProperty("parley.mail.keyStoreName", "shared.p12");
		System.setProperty("parley.mail.keyStorePassword", "shared-secret");
		System.setProperty("parley.mail.keyStoreType", "JKS");

		SmtpServer s = new SmtpServer();

		assertEquals(store, s.getInheritedProperty("dataStore"));
		assertEquals("cluster", s.getStoreSharing().toString().toLowerCase());
		assertEquals("mail.shared.example", s.getInheritedProperty("hostname"));
		assertEquals("shared.p12", s.getKeyStoreFileName());
		assertEquals("shared-secret", s.getKeyStorePassword());
		assertEquals("JKS", s.getKeyStoreType());
	}

	@Test
	public void theServersOwnValueWins() {
		System.setProperty("parley.mail.dataStore", "shared");
		System.setProperty("parley.mail.smtp.dataStore", "own");
		System.setProperty("parley.mail.keyStoreName", "shared.p12");
		System.setProperty("parley.mail.smtp.keyStoreName", "own.p12");
		System.setProperty("parley.mail.keyStorePassword", "shared-secret");
		System.setProperty("parley.mail.smtp.keyStorePassword", "own-secret");
		System.setProperty("parley.mail.keyStoreType", "JKS");
		System.setProperty("parley.mail.smtp.keyStoreType", "PKCS12");

		SmtpServer s = new SmtpServer();

		assertEquals("own", s.getInheritedProperty("dataStore"));
		assertEquals("own.p12", s.getKeyStoreFileName());
		assertEquals("own-secret", s.getKeyStorePassword());
		assertEquals("PKCS12", s.getKeyStoreType());
	}

	@Test
	public void theIdleTimeIsFiveMinutesUnlessSet() {
		assertEquals(5 * 60_000, new SmtpServer().getMaxIdleTime());
	}

	@Test
	public void noOtherNameFallsBack() {
		System.setProperty("parley.mail.maxRecipients", "7");

		SmtpServer s = new SmtpServer();

		assertNull(s.getInheritedProperty("maxRecipients"));
		assertNull(s.getKeyStoreFileName());
		assertEquals(KeyStore.getDefaultType(), s.getKeyStoreType());
	}
}
