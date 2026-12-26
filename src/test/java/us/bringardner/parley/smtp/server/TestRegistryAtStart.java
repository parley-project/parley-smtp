package us.bringardner.parley.smtp.server;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.UserRegistry;

/** Making a server, to ask it for its settings, doesn't make the user registry */
public class TestRegistryAtStart {

	@Test
	public void theRegistryIsNotMadeWithTheServer() {
		String before = System.getProperty(UserRegistry.PROPERTY_REGISTRY);
		// a registry that can't be made: whoever tries to make it is told so
		System.setProperty(UserRegistry.PROPERTY_REGISTRY, "no.such.Registry");
		try {
			SmtpServer server = new SmtpServer();
			assertNotNull(server.getSettingDescriptors());
			server.validateSettings(Map.of());
			assertThrows(IllegalStateException.class, server::getUserRegistry);
		} finally {
			if (before == null) {
				System.clearProperty(UserRegistry.PROPERTY_REGISTRY);
			} else {
				System.setProperty(UserRegistry.PROPERTY_REGISTRY, before);
			}
		}
	}
}
