package us.bringardner.parley.smtp.queue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.json.JsonException;
import us.bringardner.parley.json.PlainJson;

/**
 * Reads what {@link QueueHistory} writes: a JSON line for each queue event, in one file per day.
 *
 * @since 2.0.0
 */
public class QueueHistoryReader {

	/** Longest range a query reads */
	public static final int MAX_DAYS = 366;

	private final FileSource directory;

	public QueueHistoryReader(FileSource directory) {
		this.directory = directory;
	}

	/**
	 * One event for each message: the latest one (of {@code types}, when given) from {@code from} (inclusive) to
	 * {@code until} (exclusive), newest first.
	 *
	 * @param text  only messages with an event whose id, addresses, status or result contain this (any case), or null
	 * @param types only events of these types, or null for all
	 * @param limit at most this many messages
	 */
	public List<Map<String, Object>> latest(Instant from, Instant until, String text, Set<String> types, int limit) throws IOException {
		String wanted = text == null || text.isBlank() ? null : text.trim().toLowerCase(Locale.ROOT);
		long fromMs = from.toEpochMilli();
		long untilMs = until.toEpochMilli();
		Map<Object, Map<String, Object>> newest = new LinkedHashMap<>();
		Set<Object> matched = new HashSet<>();
		ZoneId zone = ZoneId.systemDefault();
		// the files are named by the writer's calendar, so a day either side is read too
		LocalDate last = LocalDate.ofInstant(until, zone).plusDays(1);
		LocalDate first = LocalDate.ofInstant(from, zone).minusDays(1);
		if (first.plusDays(MAX_DAYS + 2).isBefore(last)) {
			first = last.minusDays(MAX_DAYS + 2);
		}
		for (LocalDate day = last; !day.isBefore(first); day = day.minusDays(1)) {
			List<Map<String, Object>> events = read(day);
			Collections.reverse(events);
			for (Map<String, Object> event : events) {
				long time = time(event);
				if (time < fromMs || time >= untilMs) {
					continue;
				}
				Object id = event.get("id");
				if (wanted != null && contains(event, wanted)) {
					matched.add(id);
				}
				if (types == null || types.contains(String.valueOf(event.get("type")))) {
					newest.putIfAbsent(id, event);
				}
			}
			// older days have nothing newer; a search has to go on, as a message may match in an older event
			if (wanted == null && newest.size() >= limit) {
				break;
			}
		}
		List<Map<String, Object>> ret = new ArrayList<>(newest.values());
		if (wanted != null) {
			ret.removeIf(event -> !matched.contains(event.get("id")));
		}
		ret.sort(Comparator.comparingLong(QueueHistoryReader::time).reversed());
		return ret.size() > limit ? new ArrayList<>(ret.subList(0, limit)) : ret;
	}

	/** Every event of one message in the last {@code days} days, oldest first */
	public List<Map<String, Object>> message(String id, int days) throws IOException {
		List<Map<String, Object>> ret = new ArrayList<>();
		LocalDate last = LocalDate.now().plusDays(1);
		for (LocalDate day = last.minusDays(Math.min(days, MAX_DAYS)); !day.isAfter(last); day = day.plusDays(1)) {
			for (Map<String, Object> event : read(day)) {
				if (id.equals(event.get("id"))) {
					ret.add(event);
				}
			}
		}
		return ret;
	}

	/** The events of one day's file, in the order written; none if there is no file */
	private List<Map<String, Object>> read(LocalDate day) throws IOException {
		List<Map<String, Object>> ret = new ArrayList<>();
		FileSource file = directory.getChild(QueueHistory.PREFIX + day + QueueHistory.SUFFIX);
		if (!file.isFile()) {
			return ret;
		}
		try (BufferedReader in = new BufferedReader(new InputStreamReader(file.getInputStream(), StandardCharsets.UTF_8))) {
			String line;
			while ((line = in.readLine()) != null) {
				if (line.isEmpty()) {
					continue;
				}
				try {
					ret.add(PlainJson.parseObject(line));
				} catch (JsonException e) {
					// a line still being written, or cut short when a server stopped
				}
			}
		}
		return ret;
	}

	private static boolean contains(Map<String, Object> event, String wanted) {
		for (Object value : event.values()) {
			if (String.valueOf(value).toLowerCase(Locale.ROOT).contains(wanted)) {
				return true;
			}
		}
		return false;
	}

	private static long time(Map<String, Object> event) {
		Object time = event.get("time");
		return time instanceof Number ? ((Number) time).longValue() : 0;
	}
}
