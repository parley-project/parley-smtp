package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.smtp.queue.DeliveryConfig;

/**
 * What a program that configures servers (parley-server-admin) sees: a description of every setting,
 * and values given through them ({@link SmtpServer#applySettings}) reach the server and its queue.
 * No server is started and no property is set, so nothing is left behind.
 */
public class TestSettingDescriptors {

	@TempDir
	File dir;

	private Map<String, String> values(SmtpServer s, String... pairs) {
		Map<String, String> ret = new LinkedHashMap<>();
		ret.put(s.getPropertyPrefix() + ".hostname", "mx.example.test");
		ret.put(s.getPropertyPrefix() + ".dataStore", new File(dir, "mail").getPath());
		for (int i = 0; i + 1 < pairs.length; i += 2) {
			ret.put(s.getPropertyPrefix() + "." + pairs[i], pairs[i + 1]);
		}
		return ret;
	}

	@Test
	public void everyDeliverySettingIsDescribedOnce() {
		List<String> keys = new SmtpServer(0, SmtpServer.SMTP_NAME, false).getSettingDescriptors().stream()
				.map(SettingDescriptor::getKey).collect(Collectors.toList());
		List<String> twice = keys.stream().filter(k -> keys.indexOf(k) != keys.lastIndexOf(k)).distinct().collect(Collectors.toList());
		assertEquals(List.of(), twice);
		List<String> missing = new ArrayList<>(SmtpSettings.DELIVERY);
		missing.removeAll(keys);
		// the MX cache's and the history's file system are described too
		assertEquals(List.of(), missing);
	}

	@Test
	public void theDefaultsCanBeApplied() {
		SmtpServer s = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		Map<String, String> values = values(s);
		for (SettingDescriptor d : s.getSettingDescriptors()) {
			String def = d.getDefaultValue();
			if (def != null && !def.isEmpty()) {
				values.putIfAbsent(s.getPropertyPrefix() + "." + d.getKey(), def);
			}
		}
		assertEquals(List.of(), s.validateSettings(values));
		s.applySettings(values);
	}

	@Test
	public void appliedValuesReachTheServerAndItsQueue() {
		SmtpServer s = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		s.applySettings(values(s, "maxIdleTime", "7m", "requireTls", "true", "maxAge", "2d", "smartHost", "smtp.provider.example",
				"smartHost.port", "2525"));
		assertEquals(7 * 60_000, s.getTimeout());
		assertTrue(s.isRequireTls());
		assertEquals("mx.example.test", s.getHostname());
		DeliveryConfig c = s.getQueue().getConfig();
		assertEquals("mx.example.test", c.getHostname());
		assertEquals(2L * 24 * 3_600_000, c.getMaxAge());
		assertEquals("smtp.provider.example", c.getRelayHost());
		assertEquals(2525, c.getRelayPort());
	}

	@Test
	public void valuesAppliedAfterTheQueueWasMadeReachIt() {
		SmtpServer s = new SmtpServer(0, SmtpServer.SMTP_NAME, false);
		s.applySettings(values(s, "maxAge", "2d"));
		assertEquals(2L * 24 * 3_600_000, s.getQueue().getConfig().getMaxAge());
		s.applySettings(values(s, "maxAge", "3d"));
		assertEquals(3L * 24 * 3_600_000, s.getQueue().getConfig().getMaxAge());
	}
}
