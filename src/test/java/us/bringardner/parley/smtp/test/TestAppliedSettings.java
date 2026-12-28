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

	/** loadSettings takes only the settings that are described, so the queue has to be one */
	@Test
	public void loadSettingsGathersTheQueue() {
		System.setProperty("parley.mail.smtp.queue", "other-queue");
		try {
			SmtpServer server = new SmtpServer();
			server.loadSettings();
			assertEquals("other-queue", server.getSettingDescriptors().stream()
					.filter(d -> d.getKey().equals(SmtpServer.QUEUE)).findFirst().orElseThrow().currentValue());
		} finally {
			System.clearProperty("parley.mail.smtp.queue");
		}
	}

	@Test
	public void anAppliedValueReachesItsField() {
		SmtpServer server = new SmtpServer();
		server.applySettings(Map.of("parley.mail.smtp.hostname", "mx.applied.test"));
		assertEquals("mx.applied.test", server.getHostname());
	}
}
