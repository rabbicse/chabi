using System.Net;
using System.Text.Json;

namespace ChabiFullstack.Tests;

/// <summary>CONTRACT.md §5.13 to §5.16, §6 and §7: who may read, write, delete and report.</summary>
public class NotesTests : IDisposable
{
    private readonly AppFactory app = new();
    public void Dispose() => app.Dispose();

    private string Reader() => app.Tokens.Access(["reader"], ["notes:read"], sub: "reader-1", email: "rita@example.com");
    private string Writer(string sub = "writer-1", string email = "will@example.com") =>
        app.Tokens.Access(["writer"], ["notes:read", "notes:write"], sub: sub, email: email);
    private string Editor() => app.Tokens.Access(["editor"], ["notes:read", "notes:write"], sub: "editor-1", email: "eve@example.com");
    private string Nobody() => app.Tokens.Access([], [], sub: "new-1", email: "new@example.com");

    private async Task<HttpResponseMessage> Post(string token, object body) =>
        await app.Client().SendAsync(Http.Request(HttpMethod.Post, "/api/notes", body, origin: null, contentType: null, bearer: token));

    private async Task<string> Add(string token, string text)
    {
        var response = await Post(token, new { text });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Json()).GetProperty("id").GetString()!;
    }

    private async Task<HttpResponseMessage> Delete(string token, string id) =>
        await app.Client().SendAsync(Http.Request(HttpMethod.Delete, "/api/notes/" + id, origin: null, contentType: null, bearer: token));

    private async Task<JsonElement> List(string token)
    {
        var response = await app.Client().SendAsync(Http.Get("/api/notes", bearer: token));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Json()).GetProperty("items");
    }

    [Fact]
    public async Task NoRoleCannotRead()
    {
        var response = await app.Client().SendAsync(Http.Get("/api/notes", bearer: Nobody()));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden", await response.ErrorCode());
    }

    [Fact]
    public async Task ReaderReadsButCannotWrite()
    {
        Assert.Equal(0, (await List(Reader())).GetArrayLength());
        var response = await Post(Reader(), new { text = "hi" });
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("forbidden", await response.ErrorCode());
    }

    [Fact]
    public async Task WriterAddsNotesStoredExactly()
    {
        app.Clock.Now = new DateTimeOffset(2026, 12, 9, 10, 11, 12, 345, TimeSpan.Zero);
        var text = "  <b>Hello</b> & \"you\"\n😀";
        var response = await Post(Writer(), new { text });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var note = await response.Json();
        Assert.Matches("^[0-9a-f]{16}$", note.GetProperty("id").GetString());
        Assert.Equal(text, note.GetProperty("text").GetString());
        Assert.Equal("will@example.com", note.GetProperty("author").GetString());
        Assert.Equal("2026-12-09T10:11:12Z", note.GetProperty("created_at").GetString());
        Assert.True(note.GetProperty("can_delete").GetBoolean());
        Assert.False(note.TryGetProperty("author_sub", out _));
    }

    [Fact]
    public async Task ListIsNewestFirstWithCanDeletePerViewer()
    {
        await Add(Writer(), "first");
        await Add(Writer("writer-2", "wanda@example.com"), "second");
        var forWriter = await List(Writer());
        Assert.Equal("second", forWriter[0].GetProperty("text").GetString());
        Assert.False(forWriter[0].GetProperty("can_delete").GetBoolean());
        Assert.True(forWriter[1].GetProperty("can_delete").GetBoolean());
        var forReader = await List(Reader());
        Assert.False(forReader[0].GetProperty("can_delete").GetBoolean());
        Assert.False(forReader[1].GetProperty("can_delete").GetBoolean());
        var forEditor = await List(Editor());
        Assert.True(forEditor[0].GetProperty("can_delete").GetBoolean());
        Assert.True(forEditor[1].GetProperty("can_delete").GetBoolean());
    }

    [Fact]
    public async Task WriterDeletesOwnNotOthers()
    {
        var mine = await Add(Writer(), "mine");
        var theirs = await Add(Writer("writer-2", "wanda@example.com"), "theirs");
        var refused = await Delete(Writer(), theirs);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("forbidden", await refused.ErrorCode());
        Assert.Equal(HttpStatusCode.NoContent, (await Delete(Writer(), mine)).StatusCode);
        Assert.Equal(1, (await List(Reader())).GetArrayLength());
    }

    [Fact]
    public async Task AuthorIsMatchedBySubNotEmail()
    {
        var id = await Add(Writer("writer-1", "same@example.com"), "x");
        var impostor = await Delete(Writer("writer-9", "same@example.com"), id);
        Assert.Equal(HttpStatusCode.Forbidden, impostor.StatusCode);
    }

    [Fact]
    public async Task EditorDeletesAny()
    {
        var theirs = await Add(Writer(), "theirs");
        Assert.Equal(HttpStatusCode.NoContent, (await Delete(Editor(), theirs)).StatusCode);
        var again = await Delete(Editor(), theirs);
        Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
        Assert.Equal("not_found", await again.ErrorCode());
    }

    [Fact]
    public async Task ReaderCannotDelete()
    {
        var id = await Add(Writer(), "x");
        Assert.Equal(HttpStatusCode.Forbidden, (await Delete(Reader(), id)).StatusCode);
    }

    [Fact]
    public async Task EditorRoleWithoutWritePermissionCannotDelete()
    {
        var id = await Add(Writer(), "x");
        var editorReadOnly = app.Tokens.Access(["editor"], ["notes:read"], sub: "e2");
        Assert.Equal(HttpStatusCode.Forbidden, (await Delete(editorReadOnly, id)).StatusCode);
    }

    [Fact]
    public async Task ReportsAreForEditorsOnly()
    {
        await Add(Writer(), "a");
        await Add(Writer(), "b");
        await Add(Writer("writer-2", "anna@example.com"), "c");
        await Add(Writer("writer-3", "zed@example.com"), "d");
        var refused = await app.Client().SendAsync(Http.Get("/api/reports", bearer: Writer()));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal("forbidden", await refused.ErrorCode());
        var response = await app.Client().SendAsync(Http.Get("/api/reports", bearer: Editor()));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Json();
        Assert.Equal(4, body.GetProperty("notes").GetInt32());
        var authors = body.GetProperty("authors");
        Assert.Equal("will@example.com", authors[0].GetProperty("email").GetString());
        Assert.Equal(2, authors[0].GetProperty("count").GetInt32());
        Assert.Equal("anna@example.com", authors[1].GetProperty("email").GetString());
        Assert.Equal("zed@example.com", authors[2].GetProperty("email").GetString());
    }

    public static TheoryData<string> BadTexts() =>
    [
        "",
        " ",
        " \n \n",
        new string('a', 501),
        "a\u0000b",
        "a\tb",
        "a\rb",
        "a\u007fb",
        "a�b",
    ];

    [Theory]
    [MemberData(nameof(BadTexts))]
    public async Task TextRules(string text)
    {
        var response = await Post(Writer(), new { text });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var error = (await response.Json()).GetProperty("error");
        Assert.Equal("validation_failed", error.GetProperty("code").GetString());
        Assert.Equal("must be 1 to 500 characters without control characters",
            error.GetProperty("details").GetProperty("text").GetString());
    }

    [Fact]
    public async Task UnpairedSurrogateIsRefused()
    {
        var response = await Post(Writer(), """{"text":"a\ud800b"}""");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await response.ErrorCode());
    }

    [Fact]
    public async Task FiveHundredCodePointsIsTheLimitNotUtf16Units()
    {
        var emoji = string.Concat(Enumerable.Repeat("😀", 500)); // 1000 UTF-16 units
        Assert.Equal(HttpStatusCode.Created, (await Post(Writer(), new { text = emoji })).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await Post(Writer(), new { text = new string('a', 500) })).StatusCode);
    }

    [Fact]
    public async Task WrongTypeAndBadJson()
    {
        var wrong = await Post(Writer(), new { text = 5 });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        var error = (await wrong.Json()).GetProperty("error");
        Assert.Equal("validation_failed", error.GetProperty("code").GetString());
        Assert.True(error.GetProperty("details").TryGetProperty("text", out _));

        var notObject = await Post(Writer(), "[1]");
        Assert.Equal(HttpStatusCode.BadRequest, notObject.StatusCode);
        Assert.Equal("invalid_json", await notObject.ErrorCode());

        var big = await Post(Writer(), new { text = "a", pad = new string('x', 17 * 1024) });
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, big.StatusCode);
        Assert.Equal("payload_too_large", await big.ErrorCode());
    }

    [Fact]
    public async Task BffAndApiShareOneStore()
    {
        await Add(Writer(), "from api");
        app.Chabi.OnRefresh = _ => throw new InvalidOperationException("no refresh expected");
        var cookie = $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access(["reader"], ["notes:read"]))}";
        var response = await app.Client().SendAsync(Http.Get("/bff/notes", cookie: cookie));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("from api", (await response.Json()).GetProperty("items")[0].GetProperty("text").GetString());
    }

    [Fact]
    public async Task CanDeleteNeedsWritePermissionEvenForAuthorOrEditor()
    {
        await Add(Writer(), "mine");
        var authorReadOnly = app.Tokens.Access(["writer"], ["notes:read"], sub: "writer-1", email: "will@example.com");
        Assert.False((await List(authorReadOnly))[0].GetProperty("can_delete").GetBoolean());
        var editorReadOnly = app.Tokens.Access(["editor"], ["notes:read"], sub: "e2");
        Assert.False((await List(editorReadOnly))[0].GetProperty("can_delete").GetBoolean());
    }

    // Built at run time: xUnit serializes theory data, which would turn a lone surrogate into U+FFFD.
    [Fact]
    public void UnpairedSurrogateTextIsInvalid()
    {
        foreach (var text in new[] { new string(['a', (char)0xD800, 'b']), new string([(char)0xDC00]), new string(['a', (char)0xD83D]) })
        {
            Assert.False(NoteStore.ValidText(text));
        }
    }

    [Fact]
    public void ValidTextAcceptsSurrogatePairs() => Assert.True(NoteStore.ValidText("😀"));
}
