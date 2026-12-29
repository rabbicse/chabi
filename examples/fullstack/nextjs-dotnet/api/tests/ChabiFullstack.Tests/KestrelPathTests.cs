using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

namespace ChabiFullstack.Tests;

/// <summary>
/// CONTRACT.md §4.1 "Path spellings" on a real Kestrel. Kestrel percent-decodes the path and then
/// removes dot segments, which TestServer does not do, so these requests are written by hand on a
/// loopback socket (HttpClient would clean the target up first). Every spelling carries a valid
/// Origin and JSON, so only the path check can refuse it.
/// </summary>
public sealed class KestrelPathTests : IDisposable
{
    private readonly AppFactory app;
    private readonly int port;

    public KestrelPathTests()
    {
        // Port 0: Kestrel takes a free port as it binds, so no other test can take it first. The app
        // listens on LISTEN_ADDR itself: giving UseKestrel a port would make the factory rewrite the
        // addresses, which fails when the server has already started.
        app = new AppFactory(s => s["LISTEN_ADDR"] = "127.0.0.1:0");
        app.UseKestrel();
        app.StartServer();
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
        port = new Uri(Assert.Single(addresses)).Port;
        Assert.NotEqual(0, port);
    }

    public void Dispose() => app.Dispose();

    private string Cookie() =>
        $"{AppFactory.CookieName}={app.SessionCookie(app.Tokens.Access(["writer"], ["notes:read", "notes:write"]))}";

    /// <summary>Sends one request with the target exactly as given; returns the status and the header block.</summary>
    private async Task<(int Status, string Head)> Send(string method, string target, string? body = null)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        var bytes = Encoding.UTF8.GetBytes(body ?? "");
        var head = $"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {AppFactory.Origin}\r\n" +
            $"Content-Type: application/json\r\nContent-Length: {bytes.Length}\r\nCookie: {Cookie()}\r\nConnection: close\r\n\r\n";
        var stream = tcp.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
        await stream.WriteAsync(bytes);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var answer = await reader.ReadToEndAsync();
        var headEnd = answer.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        var headers = headEnd < 0 ? answer : answer[..headEnd];
        return (int.Parse(headers.Split(' ')[1]), headers);
    }

    [Theory]
    [InlineData("POST", "/bff/notes/%2e")]
    [InlineData("POST", "/bff/notes/%2E")]
    [InlineData("POST", "/bff/notes/%2e%2e")]
    [InlineData("POST", "/bff/notes/.")]
    [InlineData("POST", "/bff/notes/x/..")]
    [InlineData("POST", "/bff/notes/")]
    [InlineData("POST", "/bff/%6eotes")]
    [InlineData("POST", "/bff/./notes")]
    [InlineData("POST", "/bff//notes")]
    [InlineData("POST", "/bff/notes;x")]
    [InlineData("DELETE", "/bff/notes/%2e")]
    [InlineData("GET", "/bff/sessions/%2e")]
    [InlineData("DELETE", "/bff/sessions/%61bc")]
    [InlineData("DELETE", "/bff/sessions/%2e")]
    [InlineData("DELETE", "/bff/sessions/abc%2f..")]
    [InlineData("POST", "/bff/signin/%2e")]
    [InlineData("POST", "/%62ff/signin")]
    [InlineData("POST", "/bff/./signin")]
    [InlineData("POST", "/x/../bff/signin")]
    [InlineData("GET", "/bff/%6de")]
    public async Task SpellingsWithAValidOriginAreRefusedOnKestrel(string method, string target)
    {
        var (status, head) = await Send(method, target, method == "POST" ? """{"text":"x","email":"ada@example.com","password":"pw"}""" : null);
        Assert.Contains(status, new[] { 403, 404, 405 });
        Assert.DoesNotContain("Set-Cookie", head, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, app.Chabi.AnyCalls);
    }

    [Fact]
    public async Task NoSpellingMakesANote()
    {
        foreach (var target in new[] { "/bff/notes/%2e", "/bff/notes/%2E", "/bff/notes/." })
        {
            await Send("POST", target, """{"text":"spelled"}""");
        }
        var (made, _) = await Send("POST", "/bff/notes", """{"text":"canonical"}""");
        Assert.Equal(201, made);
        var notes = await ReadBody("/bff/notes");
        Assert.Contains("canonical", notes);
        Assert.DoesNotContain("spelled", notes);
    }

    [Fact]
    public async Task TheCanonicalRoutesWorkOnKestrel()
    {
        Assert.Equal(200, (await Send("GET", "/bff/me")).Status);
        Assert.Equal(204, (await Send("DELETE", "/bff/sessions/abc")).Status);
        Assert.True(app.Chabi.AnyCalls > 0, "the canonical revoke reached Chabi");
    }

    private async Task<string> ReadBody(string target)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        var head = $"GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {Cookie()}\r\nConnection: close\r\n\r\n";
        var stream = tcp.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return await reader.ReadToEndAsync();
    }
}
