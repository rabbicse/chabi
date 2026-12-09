using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace ChabiFullstack;

/// <summary>
/// Notes in memory, per process (CONTRACT.md §7). They exist to show authorization: reading
/// needs notes:read, writing notes:write, deleting notes:write and (being the author, by sub,
/// or having the role editor), reports the role editor.
/// </summary>
public sealed class NoteStore(TimeProvider clock)
{
    public const string ReadPermission = "notes:read";
    public const string WritePermission = "notes:write";
    public const string EditorRole = "editor";
    public const string TextRule = "must be 1 to 500 characters without control characters";

    private sealed record Note(string Id, string Text, string AuthorEmail, string AuthorSub, DateTimeOffset CreatedAt);

    private readonly object gate = new();
    private readonly List<Note> notes = []; // oldest first

    private static bool CanDelete(Viewer v, Note n) =>
        v.Can(WritePermission) && (n.AuthorSub == v.Sub || v.Is(EditorRole));

    private static object Show(Viewer v, Note n) => new
    {
        id = n.Id,
        text = n.Text,
        author = n.AuthorEmail,
        created_at = n.CreatedAt.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        can_delete = CanDelete(v, n),
    };

    /// <summary>GET notes: 200 newest first, or 403.</summary>
    public IResult List(Viewer v)
    {
        if (!v.Can(ReadPermission))
        {
            return Errors.Write(403, "forbidden", "the permission notes:read is required");
        }
        lock (gate)
        {
            return Results.Json(new { items = Enumerable.Reverse(notes).Select(n => Show(v, n)).ToList() });
        }
    }

    /// <summary>POST notes: 201 with the note, 403, or a body error.</summary>
    public async Task<IResult> AddAsync(Viewer v, HttpRequest request)
    {
        if (!v.Can(WritePermission))
        {
            return Errors.Write(403, "forbidden", "the permission notes:write is required");
        }
        var (body, error) = await JsonBody.ReadAsync(request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("text", out var text, out error))
        {
            return Errors.Validation("text", TextRule);
        }
        if (!ValidText(text))
        {
            return Errors.Validation("text", TextRule);
        }
        var now = clock.GetUtcNow();
        var note = new Note(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)), text, v.Email, v.Sub,
            new DateTimeOffset(now.UtcTicks - now.UtcTicks % TimeSpan.TicksPerSecond, TimeSpan.Zero));
        lock (gate)
        {
            notes.Add(note);
        }
        return Results.Json(Show(v, note), statusCode: 201);
    }

    /// <summary>DELETE notes/{id}: 204, 403 or 404.</summary>
    public IResult Delete(Viewer v, string id)
    {
        if (!v.Can(WritePermission))
        {
            return Errors.Write(403, "forbidden", "the permission notes:write is required");
        }
        lock (gate)
        {
            var note = notes.Find(n => n.Id == id);
            if (note is null)
            {
                return Errors.Write(404, "not_found", "no such note");
            }
            if (!CanDelete(v, note))
            {
                return Errors.Write(403, "forbidden", "only the author or an editor may delete this note");
            }
            notes.Remove(note);
        }
        return Results.NoContent();
    }

    /// <summary>GET reports: notes per author, for editors.</summary>
    public IResult Report(Viewer v)
    {
        if (!v.Is(EditorRole))
        {
            return Errors.Write(403, "forbidden", "the role editor is required");
        }
        lock (gate)
        {
            var authors = notes.GroupBy(n => n.AuthorEmail)
                .Select(g => new { email = g.Key, count = g.Count() })
                .OrderByDescending(a => a.count)
                .ThenBy(a => a.email, StringComparer.Ordinal)
                .ToList();
            return Results.Json(new { notes = notes.Count, authors });
        }
    }

    /// <summary>
    /// CONTRACT.md §7.2: 1 to 500 code points, at least one that is not a space or newline,
    /// no control character but newline, no U+007F, no U+FFFD, no unpaired surrogate.
    /// </summary>
    public static bool ValidText(string text)
    {
        if (text.Length == 0)
        {
            return false;
        }
        var count = 0;
        var visible = false;
        for (var i = 0; i < text.Length; i++)
        {
            // Rune.DecodeFromUtf16 reports an unpaired surrogate as invalid.
            if (Rune.DecodeFromUtf16(text.AsSpan(i), out var rune, out var used) != System.Buffers.OperationStatus.Done)
            {
                return false;
            }
            i += used - 1;
            var c = rune.Value;
            if ((c < 0x20 && c != 0x0A) || c == 0x7F || c == 0xFFFD)
            {
                return false;
            }
            if (c != 0x20 && c != 0x0A)
            {
                visible = true;
            }
            if (++count > 500)
            {
                return false;
            }
        }
        return visible;
    }
}
