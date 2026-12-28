package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.smtp.server.SmtpServer;

/** Applying a setting changes that setting only. No server is started, so nothing is left open. */
public class TestAppliedSettings {

	@Test
	public void aValueSetInCodeStaysWhenAnotherSettingIsApplied() {
		SmtpServer server = new SmtpServer();
		server.setMaxRecipients(3);
		server.applySettings(Map.of("parley.mail.smtp.hostname", "mx.applied.test"));
		assertEquals(3, server.getMaxRecipients());
	}

	@Test
	public void anAppliedValueReachesItsField() {
		SmtpServer server = new SmtpServer();
		server.applySettings(Map.of("parley.mail.smtp.hostname", "mx.applied.test"));
		assertEquals("mx.applied.test", server.getHostname());
	}
}
