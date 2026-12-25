package us.bringardner.parley.smtp.dkim;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.RSAPublicKeySpec;

import us.bringardner.parley.files.FileSource;

/**
 * The signing key of the mail system: one for every mail server that shares the mail store, kept in the store as
 * {@value #DIRECTORY}/{@value #FILE} (a {@code selector:} line and the private key in PEM). The first server that
 * finds none makes it; the file is claimed with {@link FileSource#createNewFile()}, so only one does.
 *
 * @since 2.0.1
 */
public final class SharedDkimKey {

	public static final String DIRECTORY = ".dkim";
	public static final String FILE = "shared.key";

	/** an RSA key to start from, with the selector its public key is published under */
	public static final class Existing {
		private final String selector;
		private final String pem;

		public Existing(String selector, String pem) {
			this.selector = selector;
			this.pem = pem;
		}
	}

	private static final String SELECTOR = "selector:";
	private static final String END = "-----END PRIVATE KEY-----";
	/** how long a claimed but unwritten file is left alone before it is taken to be a server that died */
	private static final long ABANDONED = 60_000;

	private final String selector;
	private final PrivateKey key;
	private final String record;

	private SharedDkimKey(String selector, PrivateKey key) throws GeneralSecurityException {
		this.selector = selector;
		this.key = key;
		this.record = DkimKeys.dnsRecord(publicKey(key));
	}

	public String getSelector() {
		return selector;
	}

	public PrivateKey getPrivateKey() {
		return key;
	}

	/** @return the TXT record to publish at selector._domainkey.domain */
	public String getRecord() {
		return record;
	}

	/**
	 * Read the key, making it when there is none.
	 *
	 * @param store    the mail store
	 * @param existing an RSA key to start from, with its selector, or null to generate one
	 * @throws IOException if the store can't be used, or another server is still writing the key
	 */
	public static SharedDkimKey open(FileSource store, Existing existing) throws IOException, GeneralSecurityException {
		FileSource dir = store.getChild(DIRECTORY);
		if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
			throw new IOException("Can't make " + dir.getAbsolutePath());
		}
		FileSource file = dir.getChild(FILE);
		for (int tries = 0; tries < 50; tries++) {
			file = dir.getChild(FILE); // a new one each time: what the last one saw may be kept
			if (file.createNewFile()) {
				return write(file, existing);
			}
			String text;
			try (InputStream in = file.getInputStream()) {
				text = new String(in.readAllBytes(), StandardCharsets.US_ASCII);
			}
			if (text.contains(END)) {
				return read(text, file);
			}
			if (System.currentTimeMillis() - file.lastModified() > ABANDONED) {
				file.delete();
				continue;
			}
			try {
				Thread.sleep(100);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				break;
			}
		}
		throw new IOException("The mail signing key in " + file.getAbsolutePath() + " is not written yet");
	}

	private static SharedDkimKey write(FileSource file, Existing existing) throws IOException, GeneralSecurityException {
		boolean written = false;
		try {
			// only for the server's account, as far as the file system can say so
			file.setReadable(false, false);
			file.setReadable(true, true);
			SharedDkimKey ret;
			if (existing == null) {
				PrivateKey key = DkimKeys.generate("rsa").getPrivate();
				byte[] hash = MessageDigest.getInstance("SHA-256").digest(publicKey(key).getEncoded());
				ret = new SharedDkimKey(String.format("mail-%02x%02x", hash[0] & 0xff, hash[1] & 0xff), key);
			} else {
				ret = new SharedDkimKey(existing.selector, DkimKeys.privateKey(existing.pem));
			}
			try (OutputStream out = file.getOutputStream()) {
				out.write((SELECTOR + " " + ret.selector + "\n" + DkimKeys.toPem(ret.key)).getBytes(StandardCharsets.US_ASCII));
			}
			written = true;
			return ret;
		} finally {
			if (!written) {
				file.delete();
			}
		}
	}

	private static SharedDkimKey read(String text, FileSource file) throws IOException, GeneralSecurityException {
		String first = text.split("\\r?\\n", 2)[0].trim();
		if (!first.startsWith(SELECTOR)) {
			throw new IOException("Not a mail signing key: " + file.getAbsolutePath());
		}
		return new SharedDkimKey(first.substring(SELECTOR.length()).trim(), DkimKeys.privateKey(text));
	}

	/** @return true if this kind of key can be the shared one: its public key has to be found from it */
	public static boolean usable(PrivateKey key) {
		return key instanceof RSAPrivateCrtKey;
	}

	private static PublicKey publicKey(PrivateKey key) throws GeneralSecurityException {
		if (!usable(key)) {
			throw new GeneralSecurityException("The shared mail signing key is an RSA key");
		}
		RSAPrivateCrtKey rsa = (RSAPrivateCrtKey) key;
		BigInteger modulus = rsa.getModulus();
		return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, rsa.getPublicExponent()));
	}
}
