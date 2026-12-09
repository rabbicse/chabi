package com.example.chabi.fullstack;

import com.example.chabi.fullstack.TokenVerifier.Claims;
import com.example.chabi.fullstack.chabi.ChabiError;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The notes store (CONTRACT.md section 7): in memory, per process, shared by /bff and /api.
 * Notes exist to show authorization: reading needs notes:read, writing notes:write, and deleting
 * someone else's note the role editor.
 */
public final class Notes {

    public static final String READ = "notes:read";
    public static final String WRITE = "notes:write";
    public static final String EDITOR = "editor";
    public static final String TEXT_RULE = "must be 1 to 500 characters without control characters";

    /** A stored note; {@code authorSub} is never shown. */
    public record Note(String id, String text, String author, String authorSub, Instant createdAt) {}

    private static final SecureRandom RANDOM = new SecureRandom();

    private final Clock clock;
    private final List<Note> notes = new ArrayList<>(); // newest first

    public Notes(Clock clock) {
        this.clock = clock;
    }

    /** Section 7.2: 1 to 500 code points, not only spaces and newlines, no control characters. */
    public static boolean validText(String t) {
        if (t == null) {
            return false;
        }
        int count = 0;
        boolean visible = false;
        for (int i = 0; i < t.length(); ) {
            int cp = t.codePointAt(i);
            if (cp >= 0xD800 && cp <= 0xDFFF) {
                return false; // unpaired surrogate
            }
            if ((cp < 0x20 && cp != 0x0A) || cp == 0x7F || cp == 0xFFFD) {
                return false;
            }
            if (cp != 0x20 && cp != 0x0A) {
                visible = true;
            }
            count++;
            i += Character.charCount(cp);
        }
        return count >= 1 && count <= 500 && visible;
    }

    public synchronized List<Note> list() {
        return List.copyOf(notes);
    }

    /** Adds a note by the caller; the caller's permission is checked by the controller. */
    public synchronized Note add(String text, Claims author) {
        byte[] id = new byte[8];
        RANDOM.nextBytes(id);
        Note n = new Note(HexFormat.of().formatHex(id), text, author.email(), author.sub(),
                clock.instant().truncatedTo(ChronoUnit.SECONDS));
        notes.add(0, n);
        return n;
    }

    /** Deletes a note: the author (by sub) or an editor. */
    public synchronized void delete(String id, Claims viewer) {
        Note n = notes.stream().filter(x -> x.id().equals(id)).findFirst()
                .orElseThrow(() -> new ChabiError(404, "not_found", "no such note"));
        if (!mayDelete(n, viewer)) {
            throw new ChabiError(403, "forbidden", "only the author or an editor may delete this note");
        }
        notes.remove(n);
    }

    static boolean mayDelete(Note n, Claims viewer) {
        return viewer.can(WRITE) && (n.authorSub().equals(viewer.sub()) || viewer.is(EDITOR));
    }

    /** A note as the viewer sees it (section 7.1). */
    public static Map<String, Object> view(Note n, Claims viewer) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", n.id());
        m.put("text", n.text());
        m.put("author", n.author());
        m.put("created_at", Web.time(n.createdAt()));
        m.put("can_delete", mayDelete(n, viewer));
        return m;
    }

    /** Section 5.16: the number of notes and the count per author, by count then email. */
    public synchronized Map<String, Object> report() {
        Map<String, Integer> counts = new TreeMap<>();
        notes.forEach(n -> counts.merge(n.author(), 1, Integer::sum));
        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(counts.entrySet());
        sorted.sort(Comparator.<Map.Entry<String, Integer>>comparingInt(Map.Entry::getValue).reversed()
                .thenComparing(Map.Entry::getKey));
        List<Map<String, Object>> authors = new ArrayList<>();
        for (Map.Entry<String, Integer> e : sorted) {
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("email", e.getKey());
            a.put("count", e.getValue());
            authors.add(a);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("notes", notes.size());
        out.put("authors", authors);
        return out;
    }
}
