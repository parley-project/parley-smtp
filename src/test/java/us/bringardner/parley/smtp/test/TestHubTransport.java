package us.bringardner.parley.smtp.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.FileSourceFactory;
import us.bringardner.parley.net.ServerTestSupport;
import us.bringardner.parley.smtp.server.SmtpServer;

/**
 * How SMTP runs on ParleyServer's connections: the implicit TLS port, commands a client sends in
 * clear text behind STARTTLS, and the idle timeout. The server and every client socket are closed
 * after each test.
 */
public class TestHubTransport {

	private static final String[] NAMES = { ".keyStoreName", ".keyStorePassword", ".keyStoreType" };

	@TempDir
	File dir;

	private SmtpServer server;

	@BeforeEach
	public void setUp() throws Exception {
		String keyStore = new File(dir, "keystore.p12").getAbsolutePath();
		ServerTestSupport.writeKeystore(FileSource.of(new File(keyStore)));
		String[] values = { keyStore, ServerTestSupport.KEYSTORE_PASSWORD, "PKCS12" };
		for (String prefix : new String[] { SmtpServer.SMTP_PREFIX, SmtpServer.SUBMISSIONS_PREFIX }) {
			for (int i = 0; i < NAMES.length; i++) {
				System.setProperty(prefix + NAMES[i], values[i]);
			}
		}
	}

	@AfterEach
	public void tearDown() {
		if (server != null) {
			server.stop();
		}
		for (String prefix : new String[] { SmtpServer.SMTP_PREFIX, SmtpServer.SUBMISSIONS_PREFIX }) {
			for (String name : NAMES) {
				System.clearProperty(prefix + name);
			}
		}
	}

	private SmtpServer start(boolean secure, String prefix) throws Exception {
		return start(0, secure, prefix);
	}

	private SmtpServer start(int port, boolean secure, String prefix) throws Exception {
		server = new SmtpServer(port, SmtpServer.SMTP_NAME, secure, prefix);
		FileSource root = FileSourceFactory.getDefaultFactory().createFileSource(new File(dir, "mail").getPath());
		server.setMaildropRoot(root);
		MailStoreSetup.setUp(root);
		server.setHostname("mx.t.test");
		server.startAndWait(10000);
		return server;
	}

	private static BufferedReader reader(Socket s) throws IOException {
		return new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII));
	}

	private static void send(Socket s, String text) throws IOException {
		s.getOutputStream().write(text.getBytes(StandardCharsets.US_ASCII));
		s.getOutputStream().flush();
	}

	/** The last line of a reply, the lines before it in {@code all} */
	private static String reply(BufferedReader in, StringBuilder all) throws IOException {
		String line = in.readLine();
		while (line != null && line.length() > 3 && line.charAt(3) == '-') {
			all.append(line).append('\n');
			line = in.readLine();
		}
		all.append(line);
		return line;
	}

	/** TLS over a connected socket, trusting the test's certificate */
	private static SSLSocket secure(Socket plain) throws Exception {
		SSLContext context = SSLContext.getInstance("TLS");
		context.init(null, new TrustManager[] { new X509TrustManager() {
			@Override
			public void checkClientTrusted(X509Certificate[] chain, String type) {
			}

			@Override
			public void checkServerTrusted(X509Certificate[] chain, String type) {
			}

			@Override
			public X509Certificate[] getAcceptedIssuers() {
				return new X509Certificate[0];
			}
		} }, new SecureRandom());
		SSLSocket ret = (SSLSocket) context.getSocketFactory().createSocket(plain, "localhost", plain.getPort(), true);
		ret.startHandshake();
		return ret;
	}

	@Test
	public void theImplicitTlsPortSpeaksTlsFromTheStart() throws Exception {
		start(true, SmtpServer.SUBMISSIONS_PREFIX);
		try (Socket plain = new Socket("localhost", server.getLocalPort())) {
			plain.setSoTimeout(10000);
			try (SSLSocket s = secure(plain)) {
				BufferedReader in = reader(s);
				assertTrue(reply(in, new StringBuilder()).startsWith("220 "));
				send(s, "EHLO client.test\r\n");
				StringBuilder ehlo = new StringBuilder();
				assertTrue(reply(in, ehlo).startsWith("250 "), ehlo.toString());
				assertFalse(ehlo.toString().contains("STARTTLS"), ehlo.toString());
				send(s, "QUIT\r\n");
				assertTrue(reply(in, new StringBuilder()).startsWith("221 "));
			}
		}
	}

	@Test
	public void aCommandSentInClearBehindStartTlsIsNeverAnswered() throws Exception {
		start(false, SmtpServer.SMTP_PREFIX);
		try (Socket plain = new Socket("localhost", server.getLocalPort())) {
			plain.setSoTimeout(10000);
			BufferedReader in = reader(plain);
			assertTrue(reply(in, new StringBuilder()).startsWith("220 "));
			send(plain, "EHLO client.test\r\n");
			assertTrue(reply(in, new StringBuilder()).startsWith("250 "));
			send(plain, "STARTTLS\r\nNOOP\r\n");
			assertTrue(reply(in, new StringBuilder()).startsWith("220 "));
			try (SSLSocket s = secure(plain)) {
				BufferedReader secured = reader(s);
				send(s, "EHLO client.test\r\n");
				StringBuilder first = new StringBuilder();
				reply(secured, first);
				// NOOP's reply would be a single 250 line, without the host name
				assertTrue(first.toString().startsWith("250-mx.t.test"), first.toString());
			}
		}
	}

	@Test
	public void anIdleConnectionIsTold421AndClosed() throws Exception {
		start(false, SmtpServer.SMTP_PREFIX);
		server.setMaxIdleTime(300);
		try (Socket s = new Socket("localhost", server.getLocalPort())) {
			s.setSoTimeout(30000);
			BufferedReader in = reader(s);
			assertTrue(reply(in, new StringBuilder()).startsWith("220 "));
			String line = in.readLine();
			assertTrue(line != null && line.startsWith("421 4.4.2"), String.valueOf(line));
			assertNull(in.readLine());
		}
	}

	@Test
	public void aStoppedServersPortAndStoreAreFree() throws Exception {
		start(false, SmtpServer.SMTP_PREFIX);
		int port = server.getLocalPort();
		server.stop();
		assertFalse(server.isRunning());
		// another server, on the same port and store
		start(port, false, SmtpServer.SMTP_PREFIX);
		assertEquals(port, server.getLocalPort());
	}
}
