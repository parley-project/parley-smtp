package us.bringardner.parley.smtp.server;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.json.PlainJson;
import us.bringardner.parley.net.server.WebInterface;
import us.bringardner.parley.smtp.queue.MailQueue;
import us.bringardner.parley.smtp.queue.MailQueueBean;
import us.bringardner.parley.smtp.queue.QueueHistory;
import us.bringardner.parley.smtp.queue.QueueHistoryReader;
import us.bringardner.parley.smtp.queue.QueuedMessageInfo;
import us.bringardner.parley.smtp.queue.QueuedRecipientInfo;

/**
 * The SMTP server's web page: the messages waiting in its queue, which can be read, tried again or deleted, and
 * the history of the queue.
 * <p>
 * Requests, their answers JSON:
 * <ul>
 * <li>{@code GET /queue}: the oldest {@value #MAX_LISTED} messages and how many there are</li>
 * <li>{@code GET /queue/<id>}: the text of a message, the start of a long one</li>
 * <li>{@code POST /flush}: try every message now</li>
 * <li>{@code POST /queue/<id>/retry}, {@code POST /queue/<id>/delete}</li>
 * <li>{@code POST /history} with {@code from} and {@code until} (ms), {@code text} and {@code types}: one event for
 * each message; with {@code id} instead, every event of that message</li>
 * </ul>
 * A change is answered with the queue as {@code GET /queue} gives it.
 */
class SmtpWebInterface implements WebInterface {

	static final int MAX_LISTED = 500;
	static final int MAX_MESSAGE_VIEW = 256 * 1024;
	static final int MAX_HISTORY = 500;

	private final SmtpServer server;

	SmtpWebInterface(SmtpServer server) {
		this.server = server;
	}

	@Override
	public byte[] resource(String name) {
		if (!SCRIPT.equals(name) && !STYLES.equals(name)) {
			return null;
		}
		try (InputStream in = SmtpWebInterface.class.getResourceAsStream("web/" + name)) {
			return in == null ? null : in.readAllBytes();
		} catch (IOException e) {
			server.logError("Can't read the page file " + name, e);
			return null;
		}
	}

	@Override
	public String call(String method, String path, String body, String user) {
		// the JSON implementation is found through the context class loader: this server's, which sees it also when
		// the server came from a plugin folder and the thread that calls did not
		Thread thread = Thread.currentThread();
		ClassLoader callers = thread.getContextClassLoader();
		thread.setContextClassLoader(SmtpWebInterface.class.getClassLoader());
		try {
			return PlainJson.write(answer(method, path == null ? "" : path, body, user));
		} catch (IOException e) {
			server.logError("The web request " + method + " " + path + " failed", e);
			throw new IllegalStateException("The request failed, see the SMTP server's log: " + e.getMessage());
		} finally {
			thread.setContextClassLoader(callers);
		}
	}

	private Object answer(String method, String path, String body, String user) throws IOException {
		if ("POST".equals(method) && path.equals("/history")) {
			return history(body);
		}
		MailQueue mail = server.getQueue();
		MailQueueBean queue = new MailQueueBean(mail, null);
		String[] p = path.substring(path.startsWith("/") ? 1 : 0).split("/");
		boolean get = "GET".equals(method);
		boolean post = "POST".equals(method);
		if (get && p.length == 1 && p[0].equals("queue")) {
			return list(queue);
		}
		if (get && p.length == 2 && p[0].equals("queue")) {
			return message(queue, p[1]);
		}
		if (post && p.length == 1 && p[0].equals("flush")) {
			queue.flush();
			server.logInfo(user + " told the queue to try every message now");
			return list(queue);
		}
		if (post && p.length == 3 && p[0].equals("queue") && p[2].equals("retry")) {
			if (!queue.retry(p[1])) {
				throw gone(p[1]);
			}
			server.logInfo(user + " told the queue to try " + p[1] + " now");
			return list(queue);
		}
		if (post && p.length == 3 && p[0].equals("queue") && p[2].equals("delete")) {
			if (!queue.delete(p[1])) {
				if (queue.getMessage(p[1]) == null) {
					throw gone(p[1]);
				}
				throw new IllegalStateException("The message is being delivered right now; try again in a moment");
			}
			server.logInfo(user + " deleted " + p[1] + " from the queue");
			return list(queue);
		}
		throw new IllegalArgumentException("Unknown request " + method + " " + path);
	}

	private Object history(String body) throws IOException {
		Map<String, Object> ask = body == null || body.isBlank() ? Map.of() : PlainJson.parseObject(body);
		server.getQueue(); // the history is made with the queue
		QueueHistory history = server.getQueueHistory();
		Map<String, Object> ret = new LinkedHashMap<>();
		// none: it is turned off, or this server uses another server's queue
		ret.put("kept", history != null);
		if (history == null) {
			ret.put("events", List.of());
			return ret;
		}
		QueueHistoryReader reader = new QueueHistoryReader(history.getDirectory());
		if (ask.get("id") != null) {
			ret.put("events", reader.message(String.valueOf(ask.get("id")), QueueHistoryReader.MAX_DAYS));
			return ret;
		}
		long now = System.currentTimeMillis();
		long until = number(ask.get("until"), now);
		long from = number(ask.get("from"), until - 86_400_000L);
		Set<String> types = null;
		Object wanted = ask.get("types");
		if (wanted instanceof List && !((List<?>) wanted).isEmpty()) {
			types = new HashSet<>();
			for (Object type : (List<?>) wanted) {
				types.add(String.valueOf(type));
			}
		}
		Object text = ask.get("text");
		ret.put("limit", MAX_HISTORY);
		ret.put("events", reader.latest(Instant.ofEpochMilli(Math.min(from, until)), Instant.ofEpochMilli(Math.max(from, until)),
				text == null ? null : String.valueOf(text), types, MAX_HISTORY));
		return ret;
	}

	private static long number(Object value, long otherwise) {
		return value instanceof Number ? ((Number) value).longValue() : otherwise;
	}

	private static IllegalArgumentException gone(String id) {
		return new IllegalArgumentException("The message " + id + " is no longer in the queue");
	}

	private Map<String, Object> list(MailQueueBean queue) {
		List<QueuedMessageInfo> all = queue.getMessages();
		List<Object> messages = new ArrayList<>();
		for (QueuedMessageInfo m : all.subList(0, Math.min(all.size(), MAX_LISTED))) {
			List<Object> recipients = new ArrayList<>();
			boolean pending = false;
			for (QueuedRecipientInfo r : m.getRecipients()) {
				pending |= "PENDING".equals(r.getStatus());
				Map<String, Object> to = new LinkedHashMap<>();
				to.put("address", r.getAddress());
				to.put("status", r.getStatus());
				to.put("attempts", r.getAttempts());
				to.put("lastStatus", r.getLastStatus());
				to.put("lastResult", r.getLastResult());
				recipients.add(to);
			}
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("id", m.getId());
			o.put("created", m.getCreated());
			o.put("from", m.getFrom());
			o.put("submitter", m.getSubmitter());
			o.put("size", m.getSize());
			o.put("pending", pending);
			o.put("nextAttempt", m.getNextAttempt());
			o.put("recipients", recipients);
			messages.add(o);
		}
		Map<String, Object> ret = new LinkedHashMap<>();
		ret.put("running", queue.isRunning());
		ret.put("total", all.size());
		ret.put("messages", messages);
		return ret;
	}

	private Map<String, Object> message(MailQueueBean queue, String id) throws IOException {
		QueuedMessageInfo info = queue.getMessage(id);
		String text = info == null ? null : queue.readContent(id, MAX_MESSAGE_VIEW);
		if (text == null) {
			throw gone(id);
		}
		if (info.getSize() > MAX_MESSAGE_VIEW) {
			text += "\r\n\r\n[... " + (info.getSize() - MAX_MESSAGE_VIEW) + " more bytes not shown]";
		}
		Map<String, Object> ret = new LinkedHashMap<>();
		ret.put("id", id);
		ret.put("text", text);
		return ret;
	}
}
